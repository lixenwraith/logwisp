package pipeline

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/flow"
	"github.com/lixenwraith/logwisp/internal/plugin"
	"github.com/lixenwraith/logwisp/internal/session"
	"github.com/lixenwraith/logwisp/internal/sink"
	"github.com/lixenwraith/logwisp/internal/source"

	"github.com/lixenwraith/log"
)

// finiteSource publishes n entries as soon as it starts, then those feed
// sends when there is one, and ends once feed and hold close, when there are
// those. Entries carry its id as their Source. With fail it does not start,
// as a source whose port is taken; stopped unstarted, it closes its queues,
// as the plugins do.
type finiteSource struct {
	id    string
	n     int
	fail  bool
	hold  chan struct{}
	feed  chan string
	subs  []*core.Queue[core.LogEntry]
	begun atomic.Bool // taken by Start, or by a Stop before it

	confirm bool // as a chain source's settings
	sink    string
	asked   bool
}

func (s *finiteSource) Capabilities() []core.Capability { return nil }
func (s *finiteSource) Confirms() (string, bool)        { return s.sink, s.confirm }
func (s *finiteSource) Ask()                            { s.asked = true }
func (s *finiteSource) Subscribe() *core.Queue[core.LogEntry] {
	q := core.NewQueue[core.LogEntry](1)
	s.subs = append(s.subs, q)
	return q
}
func (s *finiteSource) Start() error {
	if s.fail {
		return errors.New("address already in use")
	}
	if !s.begun.CompareAndSwap(false, true) {
		return nil
	}
	go func() {
		for i := range s.n {
			for _, q := range s.subs {
				msg := strconv.Itoa(i)
				q.Put(nil, core.LogEntry{Time: time.Now(), Source: s.id, Message: msg, RawSize: int64(len(msg))})
			}
		}
		for s.feed != nil {
			msg, ok := <-s.feed
			if !ok {
				break
			}
			for _, q := range s.subs {
				q.Put(nil, core.LogEntry{Time: time.Now(), Source: s.id, Message: msg, RawSize: int64(len(msg))})
			}
		}
		if s.hold != nil {
			<-s.hold
		}
		for _, q := range s.subs {
			q.Close()
		}
	}()
	return nil
}
func (s *finiteSource) Stop() {
	if s.begun.CompareAndSwap(false, true) {
		for _, q := range s.subs {
			q.Close()
		}
	}
}
func (s *finiteSource) GetStats() source.SourceStats { return source.SourceStats{} }

// queue is a sink's input that is full once it holds limit events; one of
// limit zero is full from the start, as an input nobody reads
func queue(limit int) *core.Queue[core.TransportEvent] {
	q := core.NewQueue[core.TransportEvent](limit)
	if limit == 0 {
		q.Offer(core.TransportEvent{})
	}
	return q
}

// slowSink applies backpressure; a nil out never reads at all
type slowSink struct {
	in  *core.Queue[core.TransportEvent]
	out chan string
}

func (s *slowSink) Capabilities() []core.Capability {
	return []core.Capability{core.CapBackpressure}
}
func (s *slowSink) Input() *core.Queue[core.TransportEvent] { return s.in }
func (s *slowSink) Start(context.Context) error {
	if s.out != nil {
		go func() {
			var events []core.TransportEvent
			for range s.in.Ready() {
				events, _ = s.in.Take(events[:0], 1)
				for _, e := range events {
					time.Sleep(10 * time.Microsecond)
					s.out <- e.Entry.Message
				}
			}
		}()
	}
	return nil
}
func (s *slowSink) Stop()                    {}
func (s *slowSink) GetStats() sink.SinkStats { return sink.SinkStats{} }

// fullSink declares no backpressure and never reads its input: dispatch drops
// every event for it once that is full
type fullSink struct {
	in *core.Queue[core.TransportEvent]
}

func (s *fullSink) Capabilities() []core.Capability { return nil }

// saysSink is a fullSink that says what became of its events
type saysSink struct{ fullSink }

func (s *saysSink) Capabilities() []core.Capability         { return []core.Capability{core.CapConfirm} }
func (s *fullSink) Input() *core.Queue[core.TransportEvent] { return s.in }
func (s *fullSink) Start(context.Context) error             { return nil }
func (s *fullSink) Stop()                                   {}
func (s *fullSink) GetStats() sink.SinkStats                { return sink.SinkStats{} }

var testSinks = map[string]sink.Sink{}

// The fakes take catalogue types that no plugin package registers in this
// test binary
func init() {
	plugin.RegisterSource("random", func(id string, cfg map[string]any, _ *log.Logger, _ *session.Proxy) (source.Source, error) {
		n, _ := strconv.Atoi(fmt.Sprint(cfg["n"]))
		hold, _ := cfg["hold"].(chan struct{})
		feed, _ := cfg["feed"].(chan string)
		fail, _ := cfg["fail"].(bool)
		confirm, _ := cfg["confirm"].(bool)
		sink, _ := cfg["confirm_sink"].(string)
		return &finiteSource{id: id, n: n, fail: fail, hold: hold, feed: feed, confirm: confirm, sink: sink}, nil
	})
	for _, typ := range []string{"null", "tcp_chain"} {
		plugin.RegisterSink(typ, func(id string, _ map[string]any, _ *log.Logger, _ *session.Proxy) (sink.Sink, error) {
			return testSinks[id], nil
		})
	}
}

// What sources published before another failed to start reaches the sinks
// once the pipeline stops, whichever of them started first
func TestAFailedStartDeliversWhatStartedSourcesPublished(t *testing.T) {
	s := &slowSink{in: queue(1000)}
	testSinks[t.Name()] = s
	for range 20 {
		p, err := NewPipeline(&config.PipelineConfig{
			Name: t.Name(),
			PluginSources: []config.PluginSourceConfig{
				{ID: "eager", Type: "random", Config: map[string]any{"n": 100}},
				{ID: "taken", Type: "random", Config: map[string]any{"fail": true}},
			},
			PluginSinks: []config.PluginSinkConfig{{ID: t.Name(), Type: "null"}},
		}, log.NewLogger())
		if err != nil {
			t.Fatal(err)
		}
		if p.Start() == nil {
			t.Fatal("a source failing to start went unreported")
		}
		want := 0
		if p.Sources["eager"].(*finiteSource).begun.Load() {
			want = 100
		}
		p.Shutdown()
		if got, _ := s.in.Take(nil, 0); len(got) != want {
			t.Fatalf("the sinks got %d of the %d entries published", len(got), want)
		}
	}
}

func newTestPipeline(t *testing.T, n int, s *slowSink) *Pipeline {
	t.Helper()
	testSinks[t.Name()] = s
	p, err := NewPipeline(&config.PipelineConfig{
		Name:          t.Name(),
		PluginSources: []config.PluginSourceConfig{{ID: "src", Type: "random", Config: map[string]any{"n": n}}},
		PluginSinks:   []config.PluginSinkConfig{{ID: t.Name(), Type: "null"}},
	}, log.NewLogger())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A pipeline whose sinks are all chain sinks, which send the entry itself,
// formats nothing, unless a viewer's tap shows the payload
func TestChainSinksAloneSkipFormattingUnlessTapped(t *testing.T) {
	const n = 10
	for _, tapped := range []bool{false, true} {
		s := &fullSink{in: queue(n)}
		testSinks[t.Name()] = s
		p, err := NewPipeline(&config.PipelineConfig{
			Name:          t.Name(),
			PluginSources: []config.PluginSourceConfig{{ID: "src", Type: "random", Config: map[string]any{"n": n}}},
			PluginSinks:   []config.PluginSinkConfig{{ID: t.Name(), Type: "tcp_chain"}},
		}, log.NewLogger())
		if err != nil {
			t.Fatal(err)
		}
		if tapped {
			p.SetTap(core.NewTap(n, 0))
		}
		if err := p.Start(); err != nil {
			t.Fatal(err)
		}
		<-p.Finished()
		p.Shutdown()
		formatted := p.flow.Load().GetStats()["total_formatted"]
		events, _ := s.in.Take(nil, 0)
		if want := map[bool]uint64{true: n}[tapped]; formatted != want || len(events) != n ||
			events[0].Entry.Message != "0" || (len(events[0].Payload) > 0) != tapped {
			t.Errorf("tapped %v: %v formatted, %d events: %+v", tapped, formatted, len(events), events)
		}
	}
}

// A source that publishes from its first moment loses nothing to a slow sink,
// and the pipeline reports Finished when its input ends.
func TestFiniteInputReachesBackpressureSinkWhole(t *testing.T) {
	const n = 2000
	s := &slowSink{in: queue(1), out: make(chan string, n)}
	p := newTestPipeline(t, n, s)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Finished():
	case <-time.After(10 * time.Second):
		t.Fatal("pipeline did not finish at the end of its input")
	}
	for i := range n {
		if got := <-s.out; got != strconv.Itoa(i) {
			t.Fatalf("entry %d = %s", i, got)
		}
	}
	p.Shutdown()
}

// Stop releases a dispatch blocked on a sink that never reads
func TestStopReleasesStalledBackpressureSink(t *testing.T) {
	p := newTestPipeline(t, 100, &slowSink{in: queue(1)})
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	stopped := make(chan struct{})
	go func() { p.Shutdown(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop blocked behind a stalled backpressure sink")
	}
}

// The tap gets each entry's verdict under its source's id: the stage that
// dropped it, or what dispatch offered the sinks. Drops come only when All is
// set, and heartbeats come as passed, from no source.
func TestTapSeesEachVerdict(t *testing.T) {
	const n = 1000
	verdict := func(msg string) (string, int) {
		switch {
		case len(msg) > 2:
			return "rate_limit", 0
		case strings.HasPrefix(msg, "1"):
			return "filters", 0
		case !strings.HasSuffix(msg, "0"):
			return "filters", 1
		}
		return "", 0
	}
	for _, all := range []bool{false, true} {
		hold := make(chan struct{})
		sink := &slowSink{in: queue(4 * n)}
		testSinks[t.Name()] = sink
		p, err := NewPipeline(&config.PipelineConfig{
			Name: t.Name(),
			Flow: &config.FlowConfig{
				RateLimit: &config.RateLimitConfig{EntriesPerSecond: 1e6, Policy: "drop", MaxEntrySizeBytes: 2},
				Filters:   []config.FilterConfig{{Type: "exclude", Patterns: []string{" 1"}}, {Type: "include", Patterns: []string{"0$"}}},
				Heartbeat: &config.HeartbeatConfig{Enabled: true, IntervalMS: 100},
			},
			PluginSources: []config.PluginSourceConfig{
				{ID: "a", Type: "random", Config: map[string]any{"n": n, "hold": hold}},
				{ID: "b", Type: "random", Config: map[string]any{"n": n, "hold": hold}},
			},
			PluginSinks: []config.PluginSinkConfig{{ID: t.Name(), Type: "null"}},
		}, log.NewLogger())
		if err != nil {
			t.Fatal(err)
		}
		tap := core.NewTap(4*n, 0)
		tap.All.Store(all)
		p.SetTap(tap)
		if err := p.Start(); err != nil {
			t.Fatal(err)
		}
		var got []core.Tapped
		for beat := false; !beat; {
			select {
			case r := <-tap.Records():
				if beat = r.Source == ""; beat && (r.Stage != "" || r.Event.Entry.Source != "heartbeat" || len(r.Event.Payload) == 0) {
					t.Errorf("heartbeat %+v", r)
				}
				got = append(got, r)
			case <-time.After(5 * time.Second):
				t.Fatal("no heartbeat reached the tap")
			}
		}
		close(hold)
		<-p.Finished()
		p.Shutdown()
		for len(tap.Records()) > 0 {
			got = append(got, <-tap.Records())
		}

		seen, passed := map[string]int{}, 0
		for _, r := range got {
			e := r.Event.Entry
			if r.Stage == "" {
				passed++
			}
			if r.Source == "" {
				continue
			}
			stage, index := verdict(e.Message)
			if r.Pipeline != t.Name() || r.Source != e.Source || r.Stage != stage || r.Index != index ||
				stage == "" && string(r.Event.Payload) != e.Message+"\n" {
				t.Errorf("all=%v: %s %q: got %s %s[%d] %q, want %s[%d]", all, r.Source, e.Message, r.Pipeline, r.Stage, r.Index, r.Event.Payload, stage, index)
			}
			seen[r.Source+e.Message]++
		}
		for i := range n {
			msg := strconv.Itoa(i)
			want := 1
			if stage, _ := verdict(msg); stage != "" && !all {
				want = 0
			}
			for _, id := range []string{"a", "b"} {
				if seen[id+msg] != want {
					t.Errorf("all=%v: %s %q tapped %d times, want %d", all, id, msg, seen[id+msg], want)
				}
			}
		}
		if tap.Dropped() != 0 || sink.in.Len() != passed {
			t.Errorf("all=%v: a tap with room dropped %d; the sink got %d, %d passed", all, tap.Dropped(), sink.in.Len(), passed)
		}
	}
}

// A tap nobody reads costs the pipeline nothing: every entry still reaches
// the sink, and the tap counts what it could not take.
func TestFullTapNeverStallsAPipeline(t *testing.T) {
	const n = 2000
	s := &slowSink{in: queue(1), out: make(chan string, n)}
	p := newTestPipeline(t, n, s)
	tap := core.NewTap(1, 0)
	p.SetTap(tap)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Finished():
	case <-time.After(10 * time.Second):
		t.Fatal("a full tap stalled the pipeline")
	}
	for i := range n {
		select {
		case <-s.out:
		case <-time.After(5 * time.Second):
			t.Fatalf("the sink got %d of %d", i, n)
		}
	}
	p.Shutdown()
	if tap.Dropped() != n-1 {
		t.Fatalf("tap dropped %d, want %d", tap.Dropped(), n-1)
	}
}

// SetFlow swaps the flow under running sources: the next entry takes the new
// stages, the heartbeat follows the flow, and the flow's totals go on while
// its filters' start over
func TestSetFlowSwapsTheFlowInPlace(t *testing.T) {
	feed := make(chan string)
	testSinks[t.Name()] = &slowSink{in: queue(64)}
	exclude := func(pattern string) []config.FilterConfig {
		return []config.FilterConfig{{Type: "exclude", Patterns: []string{pattern}}}
	}
	p, err := NewPipeline(&config.PipelineConfig{
		Name:          t.Name(),
		Flow:          &config.FlowConfig{Filters: exclude("a")},
		PluginSources: []config.PluginSourceConfig{{ID: "src", Type: "random", Config: map[string]any{"feed": feed}}},
		PluginSinks:   []config.PluginSinkConfig{{ID: t.Name(), Type: "null"}},
	}, log.NewLogger())
	if err != nil {
		t.Fatal(err)
	}
	tap := core.NewTap(64, 0)
	tap.All.Store(true)
	p.SetTap(tap)
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { close(feed); p.Shutdown() }()
	beats := 0
	next := func() core.Tapped {
		t.Helper()
		for {
			select {
			case r := <-tap.Records():
				if r.Source != "" {
					return r
				}
				beats++
			case <-time.After(5 * time.Second):
				t.Fatal("nothing reached the tap")
			}
		}
	}
	verdicts := func() (out []string) {
		t.Helper()
		for _, msg := range []string{"a", "b"} {
			feed <- msg
			r := next()
			out = append(out, r.Event.Entry.Message+":"+r.Stage)
		}
		return out
	}
	swap := func(cfg *config.FlowConfig) {
		t.Helper()
		f, err := flow.NewFlow(cfg, log.NewLogger())
		if err != nil {
			t.Fatal(err)
		}
		p.SetFlow(cfg, f)
		if p.Config.Flow != cfg {
			t.Fatal("the pipeline's configuration kept the earlier flow")
		}
	}

	if got := verdicts(); !slices.Equal(got, []string{"a:filters", "b:"}) {
		t.Fatalf("before the swap: %v", got)
	}
	swap(&config.FlowConfig{Filters: exclude("b"), Heartbeat: &config.HeartbeatConfig{Enabled: true, IntervalMS: 100}})
	if got := verdicts(); !slices.Equal(got, []string{"a:", "b:filters"}) {
		t.Fatalf("after the swap: %v", got)
	}
	for deadline := time.Now().Add(5 * time.Second); beats == 0; {
		select {
		case r := <-tap.Records():
			if r.Source == "" {
				beats++
			}
		case <-time.After(time.Until(deadline)):
			t.Fatal("the swapped-in flow's heartbeat never beat")
		}
	}
	stats := p.GetStats()
	flowStats := stats["flow"].(map[string]any)
	filters := flowStats["filters"].(map[string]any)
	if stats["total_processed"] != uint64(4) || stats["total_filtered"] != uint64(2) || flowStats["total_dropped"] != uint64(2) || filters["total_processed"] != uint64(2) {
		t.Fatalf("totals: processed %v, filtered %v, flow dropped %v, the new filters took %v",
			stats["total_processed"], stats["total_filtered"], flowStats["total_dropped"], filters["total_processed"])
	}

	swap(&config.FlowConfig{})
	time.Sleep(20 * time.Millisecond) // a beat already sent may still arrive
	for len(tap.Records()) > 0 {
		<-tap.Records()
	}
	time.Sleep(250 * time.Millisecond)
	for len(tap.Records()) > 0 {
		if r := <-tap.Records(); r.Source == "" {
			t.Fatal("the heartbeat outlived its flow")
		}
	}
}

// A full sink's drops count for it alone; the pipeline's total is their sum
func TestDispatchCountsEachSinksDrops(t *testing.T) {
	const n = 200
	full, slow := t.Name()+"/full", t.Name()+"/slow"
	testSinks[full] = &fullSink{in: queue(0)}
	got := &slowSink{in: queue(1), out: make(chan string, n)}
	testSinks[slow] = got
	p, err := NewPipeline(&config.PipelineConfig{
		Name:          t.Name(),
		PluginSources: []config.PluginSourceConfig{{ID: "src", Type: "random", Config: map[string]any{"n": n}}},
		PluginSinks:   []config.PluginSinkConfig{{ID: full, Type: "null"}, {ID: slow, Type: "null"}},
	}, log.NewLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	<-p.Finished()
	for range n {
		<-got.out
	}
	p.Shutdown()
	stats := p.GetStats()
	dropped := map[string]any{}
	for _, s := range stats["sinks"].([]map[string]any) {
		dropped[s["id"].(string)] = s["dropped_entries"]
	}
	if dropped[full] != uint64(n) || dropped[slow] != uint64(0) || stats["total_dropped_by_sink"] != uint64(n) {
		t.Fatalf("dropped %v, in all %v", dropped, stats["total_dropped_by_sink"])
	}
}

// Once Stop releases dispatch, a backpressure sink with room still takes each
// entry, and only a full one drops it: a wait that the release could win too
// dropped about half of what was in flight
func TestReleasedDispatchStillFillsASinkWithRoom(t *testing.T) {
	const n = 1000
	room, full := &slowSink{in: queue(n)}, &slowSink{in: queue(0)}
	p := &Pipeline{halt: make(chan struct{}), outlets: []*outlet{{sink: room, backpressure: true}, {sink: full, backpressure: true, logger: log.NewLogger()}}}
	close(p.halt)
	for range n {
		p.dispatch([]core.TransportEvent{{}}, nil)
	}
	if room.in.Len() != n || p.outlets[0].dropped.Load() != 0 || p.outlets[1].dropped.Load() != n {
		t.Fatalf("a sink with room took %d of %d, dropped %d; a full one dropped %d",
			room.in.Len(), n, p.outlets[0].dropped.Load(), p.outlets[1].dropped.Load())
	}
}

// What becomes of an entry whose source asks is told for every sink: left out by
// a filter it is done with, a sink that can say settles it, another has it at
// the hand-over. A full sink drops it, counted, and that is the end of it too;
// one that asks to be waited for is, unless it lets the pipeline go on, and
// what a stop cuts off there is lost.
func TestASourceIsToldWhatBecameOfItsEntries(t *testing.T) {
	says, plain, waits := &fullSink{in: queue(1)}, &fullSink{in: queue(2)}, &slowSink{in: queue(5)}
	cfg := &config.FlowConfig{Filters: []config.FilterConfig{{Type: "exclude", Patterns: []string{"^noise$"}}}}
	f, err := flow.NewFlow(cfg, log.NewLogger())
	if err != nil {
		t.Fatal(err)
	}
	p := &Pipeline{Config: &config.PipelineConfig{}, halt: make(chan struct{}), outlets: []*outlet{
		{sink: says, confirms: true, logger: log.NewLogger()}, {sink: plain, logger: log.NewLogger()}, {sink: waits, backpressure: true, logger: log.NewLogger()}}}
	p.flow.Store(f)
	q := core.NewQueue[core.LogEntry](10)
	answers := make(chan string, 10)
	publish := func(messages ...string) {
		for _, m := range messages {
			q.Put(nil, core.LogEntry{Message: m, Receipt: core.NewReceipt(new(core.Run), 1, func(delivered bool) {
				answers <- fmt.Sprint(m, " ", delivered)
			})})
		}
	}
	publish("noise", "a", "b", "c", "d")
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		p.process("src", q)
	}()
	want := func(answer string) {
		t.Helper()
		select {
		case got := <-answers:
			if got != answer {
				t.Fatalf("answered %q, want %q", got, answer)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no answer, want %q", answer)
		}
	}
	want("noise true")
	var got []core.TransportEvent
	for deadline := time.Now().Add(5 * time.Second); len(got) < 4 && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		got, _ = says.in.Take(got, 0)
	}
	if len(got) != 4 || len(answers) != 0 {
		t.Fatalf("the sink that can say has %d entries, and %d answers came before it settled any", len(got), len(answers))
	}
	core.Settle(got[:1], true)
	want("a true")
	core.Settle(got[1:2], false)
	want("b false")
	core.Settle(got[2:], true)
	want("c true")
	want("d true")
	// The two that do not wait are full: they drop what comes, which nobody sends again
	says.in.Put(nil, core.TransportEvent{})
	publish("dropped")
	want("dropped true")
	// The one that waits is full too now. While it lets the pipeline go on it
	// drops as they do; holding it again, what comes waits, and is lost at the stop
	waits.in.Hold(false)
	publish("let go")
	want("let go true")
	waits.in.Hold(true)
	publish("cut")
	time.Sleep(20 * time.Millisecond)
	if len(answers) != 0 {
		t.Fatalf("answered %q at a full sink that waits", <-answers)
	}
	close(p.halt)
	q.Close()
	<-ended
	want("cut false")
	if a, b, c := p.outlets[0].dropped.Load(), p.outlets[1].dropped.Load(), p.outlets[2].dropped.Load(); a != 3 || b != 3 || c != 1 {
		t.Fatalf("%d, %d and %d entries counted as dropped, want 3, 3 and 1", a, b, c)
	}
}

// Where a peer waits for the answer, its batch goes first to the sink that
// says, which is waited for as long as the peer waits. The sink's siblings get
// the batch once it has it, their own to drop or hold: one it lost, or did not
// have in time, comes again, and was never theirs.
func TestSiblingsGetABatchOnceTheSinkThatAnswersHasIt(t *testing.T) {
	says, plain := &fullSink{in: queue(8)}, &fullSink{in: queue(8)}
	p := &Pipeline{halt: make(chan struct{}), outlets: []*outlet{{sink: plain, logger: log.NewLogger()}, {sink: says, confirms: true}}}
	answers := make(chan string, 4)
	// batch dispatches two entries of a peer that waits so long, and gives what
	// the sink that says was handed, for the test to settle as that sink would
	batch := func(name string, wait time.Duration) (gated []core.TransportEvent, returned chan struct{}) {
		r := core.NewReceipt(new(core.Run), 2, func(delivered bool) { answers <- fmt.Sprint(name, " ", delivered) })
		r.Until = time.Now().Add(wait)
		returned = make(chan struct{})
		go func() {
			defer close(returned)
			p.dispatch([]core.TransportEvent{{Entry: core.LogEntry{Message: name, Receipt: r}}, {Entry: core.LogEntry{Message: name, Receipt: r}}}, p.outlets[1])
		}()
		for deadline := time.Now().Add(5 * time.Second); len(gated) < 2 && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			gated, _ = says.in.Take(gated, 0)
		}
		if len(gated) != 2 || plain.in.Len() != 0 || len(answers) != 0 {
			t.Fatalf("%s: the sink that says has %d entries; before it settled them its sibling has %d, and %d answers came", name, len(gated), plain.in.Len(), len(answers))
		}
		return gated, returned
	}
	want := func(answer string, siblings int) {
		t.Helper()
		select {
		case got := <-answers:
			if got != answer {
				t.Fatalf("answered %q, want %q", got, answer)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no answer, want %q", answer)
		}
		got, _ := plain.in.Take(nil, 0)
		if len(got) != siblings || siblings > 0 && got[0].Entry.Receipt != nil {
			t.Fatalf("%s: the sibling got %d entries, want %d, with nothing to answer for", answer, len(got), siblings)
		}
	}
	gated, returned := batch("written", time.Minute)
	core.Settle(gated, true)
	<-returned
	want("written true", 2)

	gated, returned = batch("lost", time.Minute)
	core.Settle(gated[:1], true)
	core.Settle(gated[1:], false)
	<-returned
	want("lost false", 0)

	start := time.Now()
	gated, returned = batch("late", 100*time.Millisecond)
	<-returned
	if waited := time.Since(start); waited < 100*time.Millisecond {
		t.Fatalf("dispatch came back after %v from a sink a peer waits 100 ms for", waited)
	}
	want("late false", 0)
	core.Settle(gated, true) // written after all: its peer was told, and sends it again
	if len(answers) != 0 || plain.in.Len() != 0 {
		t.Fatalf("a batch written late: %d answers more, %d entries to the sibling", len(answers), plain.in.Len())
	}
}

// A source is asked to have its batches wait only where it is set to, and for
// the sink it names or the pipeline's one: one that can say
func TestASourceConfirmsOnlyWhereSet(t *testing.T) {
	says, plain := t.Name()+"/says", t.Name()+"/plain"
	testSinks[says], testSinks[plain] = &saysSink{fullSink{in: queue(1)}}, &fullSink{in: queue(1)}
	build := func(confirm bool, sink string, sinks ...string) (*Pipeline, error) {
		cfg := &config.PipelineConfig{Name: t.Name(),
			PluginSources: []config.PluginSourceConfig{{ID: "src", Type: "random", Config: map[string]any{"confirm": confirm, "confirm_sink": sink}}}}
		for _, id := range sinks {
			cfg.PluginSinks = append(cfg.PluginSinks, config.PluginSinkConfig{ID: id, Type: "null"})
		}
		return NewPipeline(cfg, log.NewLogger())
	}
	for _, c := range []struct {
		confirm bool
		sink    string
		sinks   []string
		answers string // the sink that does, "" for none, "-" where the pipeline is refused
	}{
		{false, "", []string{says}, ""},
		{true, "", []string{says}, says},
		{true, says, []string{plain, says}, says},
		{true, "", []string{plain, says}, "-"},
		{true, plain, []string{plain, says}, "-"},
		{true, "other", []string{plain, says}, "-"},
	} {
		p, err := build(c.confirm, c.sink, c.sinks...)
		if (err != nil) != (c.answers == "-") {
			t.Fatalf("%+v: %v", c, err)
		}
		if err != nil {
			continue
		}
		if err := p.Start(); err != nil {
			t.Fatal(err)
		}
		src := p.Sources["src"].(*finiteSource)
		if got := p.answers["src"]; src.asked != (c.answers != "") || (got == nil) != (c.answers == "") || got != nil && got.id != c.answers {
			t.Fatalf("%+v: asked %v, the sink that answers %+v", c, src.asked, got)
		}
		p.Shutdown()
	}
}

type writer func(p []byte)

func (w writer) Write(p []byte) (int, error) {
	w(p)
	return len(p), nil
}

// A sink's drops at its full queue are in lw's log, a line a minute at most with
// how many since the last: a burst's in one, and at the stop what is left
func TestDropsAreLoggedOnceAMinuteWithTheirCount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lines := make(chan string, 10)
		logger := log.NewLogger()
		logger.SetConsoleWriter(writer(func(p []byte) { lines <- string(p) }))
		if err := logger.ApplyConfigString("format=txt"); err != nil || logger.Start() != nil {
			t.Fatal(err)
		}
		defer logger.Shutdown()
		o := &outlet{id: "fwd", logger: logger}
		var told []string
		logged := func() []string {
			logger.Flush(time.Second)
			for len(lines) > 0 {
				_, count, _ := strings.Cut(<-lines, "sink fwd dropped ")
				told = append(told, strings.Join(strings.Fields(count)[:3], " "))
			}
			return told
		}
		for range 3 {
			o.drop(100)
		}
		time.Sleep(2 * time.Second)
		for range 50 {
			o.drop(1)
			time.Sleep(time.Second)
		}
		if got := logged(); !slices.Equal(got, []string{"300 dropped_in_all 300"}) {
			t.Fatalf("logged %q within the first minute", got)
		}
		time.Sleep(time.Minute)
		o.drop(7)
		o.tell()
		o.tell()
		if got := logged(); !slices.Equal(got, []string{"300 dropped_in_all 300", "50 dropped_in_all 350", "7 dropped_in_all 357"}) {
			t.Fatalf("logged %q in all", got)
		}
	})
}

// A pipeline that writes its chain peers' entries raw for want of a format is
// warned about, as their nodes are lost, one that asks for raw is not
func TestRawOnPurposeIsNotWarnedAbout(t *testing.T) {
	for _, c := range []struct {
		flow  *config.FlowConfig
		sink  string
		warns bool
	}{
		{nil, "file", true},
		{&config.FlowConfig{Format: &config.FormatConfig{}}, "file", true},
		{&config.FlowConfig{Format: &config.FormatConfig{Type: "raw"}}, "file", false},
		{&config.FlowConfig{Format: &config.FormatConfig{Type: "txt"}}, "file", false},
		{nil, "tcp_chain", false},
	} {
		var out bytes.Buffer
		logger := log.NewLogger()
		logger.SetConsoleWriter(&out)
		if err := logger.ApplyConfigString("format=txt"); err != nil || logger.Start() != nil {
			t.Fatal(err)
		}
		p := &Pipeline{logger: logger, Config: &config.PipelineConfig{Flow: c.flow,
			PluginSources: []config.PluginSourceConfig{{ID: "in", Type: "http_chain"}}, PluginSinks: []config.PluginSinkConfig{{ID: "out", Type: c.sink}}}}
		p.warnUnlabelled()
		logger.Shutdown()
		if warned := strings.Contains(out.String(), "without the node"); warned != c.warns {
			t.Errorf("flow %+v to a %s sink: warned %v, want %v", c.flow, c.sink, warned, c.warns)
		}
	}
}

// benchSource publishes n copies of entry as fast as the pipeline takes them,
// a batch at a time, as a source that has that much to read
type benchSource struct {
	n     int
	entry core.LogEntry
	subs  []*core.Queue[core.LogEntry]
}

func (s *benchSource) Capabilities() []core.Capability { return nil }
func (s *benchSource) Subscribe() *core.Queue[core.LogEntry] {
	q := core.NewQueue[core.LogEntry](1000)
	s.subs = append(s.subs, q)
	return q
}
func (s *benchSource) Start() error {
	go func() {
		batch := slices.Repeat([]core.LogEntry{s.entry}, core.BatchEntries)
		for left := s.n; left > 0; left -= len(batch) {
			batch = batch[:min(left, len(batch))]
			for _, q := range s.subs {
				q.Put(nil, batch...)
			}
		}
		for _, q := range s.subs {
			q.Close()
		}
	}()
	return nil
}
func (s *benchSource) Stop()                        {}
func (s *benchSource) GetStats() source.SourceStats { return source.SourceStats{} }

// countSink takes n events, then closes done
type countSink struct {
	in   *core.Queue[core.TransportEvent]
	n    int
	done chan struct{}
}

func (s *countSink) Capabilities() []core.Capability {
	return []core.Capability{core.CapBackpressure}
}
func (s *countSink) Input() *core.Queue[core.TransportEvent] { return s.in }
func (s *countSink) Start(context.Context) error {
	go func() {
		var events []core.TransportEvent
		for took := 0; took < s.n; took += len(events) {
			<-s.in.Ready()
			events, _ = s.in.Take(events[:0], 0)
		}
		close(s.done)
	}()
	return nil
}
func (s *countSink) Stop()                    {}
func (s *countSink) GetStats() sink.SinkStats { return sink.SinkStats{} }

func init() {
	plugin.RegisterSource("null", func(_ string, cfg map[string]any, _ *log.Logger, _ *session.Proxy) (source.Source, error) {
		return &benchSource{n: cfg["n"].(int), entry: cfg["entry"].(core.LogEntry)}, nil
	})
}

// BenchmarkPipeline is an entry's way from a source's queue through the flow
// to every sink's input, per entry
func BenchmarkPipeline(b *testing.B) {
	entry := core.LogEntry{Time: time.Now(), Source: "app.log", Level: "INFO",
		Message: "GET /api/v1/users/42 200 1.2ms user=alice request_id=7f3a9c2e", RawSize: 64}
	for _, c := range []struct {
		format string
		sinks  int
	}{{"txt", 1}, {"json", 1}, {"json", 3}} {
		b.Run(fmt.Sprintf("%s-%dsinks", c.format, c.sinks), func(b *testing.B) {
			b.ReportAllocs()
			cfg := &config.PipelineConfig{
				Name:          b.Name(),
				Flow:          &config.FlowConfig{Format: &config.FormatConfig{Type: c.format}},
				PluginSources: []config.PluginSourceConfig{{ID: "src", Type: "null", Config: map[string]any{"n": b.N, "entry": entry}}},
			}
			var sinks []*countSink
			for i := range c.sinks {
				id := fmt.Sprintf("%s/%d", b.Name(), i)
				s := &countSink{in: queue(1000), n: b.N, done: make(chan struct{})}
				testSinks[id], sinks = s, append(sinks, s)
				cfg.PluginSinks = append(cfg.PluginSinks, config.PluginSinkConfig{ID: id, Type: "null"})
			}
			p, err := NewPipeline(cfg, log.NewLogger())
			if err != nil {
				b.Fatal(err)
			}
			b.ResetTimer()
			if err := p.Start(); err != nil {
				b.Fatal(err)
			}
			for _, s := range sinks {
				<-s.done
			}
			b.StopTimer()
			p.Shutdown()
		})
	}
}
