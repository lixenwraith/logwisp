// Package pipeline runs one pipeline: its sources through the flow to its
// sinks, which start before the sources and stop after them. A full sink drops
// its events, counted for it, unless it declares core.CapBackpressure: then
// dispatch waits. A source that asks is told what became of its entries
// (core.Receipt). A tap copies what the flow decides to a viewer.
package pipeline

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/flow"
	"github.com/lixenwraith/logwisp/internal/session"
	"github.com/lixenwraith/logwisp/internal/sink"
	"github.com/lixenwraith/logwisp/internal/source"

	"github.com/lixenwraith/log"
)

type Pipeline struct {
	Config *config.PipelineConfig

	Registry *Registry
	Sources  map[string]source.Source
	Sinks    map[string]sink.Sink
	Sessions *session.Manager

	Stats  *PipelineStats
	logger *log.Logger

	flow    atomic.Pointer[flow.Flow]
	swapped chan struct{} // a flow set that the heartbeat has not taken up

	outlets []*outlet          // the sinks as dispatch offers them events, in order
	answers map[string]*outlet // by source: the sink whose answer its batches wait for
	formats bool               // a sink writes the payload: chain sinks send the entry

	tap atomic.Pointer[core.Tap] // a viewer's copy of what the flow decides

	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	running      atomic.Bool
	halt         chan struct{} // closed by Stop: backpressure events may then drop, room or not
	finished     chan struct{} // closed when every source has ended
	finishedOnce sync.Once
}

type PipelineStats struct {
	StartTime   time.Time
	SourceStats []source.SourceStats
	SinkStats   []sink.SinkStats
	FlowStats   map[string]any
}

// outlet is a sink as dispatch offers it events
type outlet struct {
	id           string
	sink         sink.Sink
	backpressure bool          // it stalls dispatch rather than drop (core.CapBackpressure)
	confirms     bool          // it settles its events' receipts (core.CapConfirm)
	dropped      atomic.Uint64 // the events dispatch dropped for it

	mu     sync.Mutex
	untold uint64      // those of them no WARN has counted yet
	due    *time.Timer // the next WARN's, nil while there is nothing to tell
	told   time.Time   // when the last was written
	logger *log.Logger
}

// drop counts n events dropped for the sink. A WARN a minute at most says how
// many, a second after the first so that it counts a burst whole: together they
// name every entry lost here.
func (o *outlet) drop(n int) {
	o.dropped.Add(uint64(n))
	o.mu.Lock()
	defer o.mu.Unlock()
	o.untold += uint64(n)
	if o.due == nil {
		o.due = time.AfterFunc(max(time.Second, time.Minute-time.Since(o.told)), o.tell)
	}
}

// tell writes the WARN that is due, if one is
func (o *outlet) tell() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.due == nil {
		return
	}
	o.due.Stop()
	o.logger.Warn("msg", "Entries dropped at a sink's full queue",
		"component", "pipeline",
		"sink", o.id,
		"dropped", o.untold,
		"dropped_in_all", o.dropped.Load(),
		"hint", "raise its buffer_size, or have the sink wait: on_full = \"wait\"")
	o.due, o.untold, o.told = nil, 0, time.Now()
}

func NewPipeline(
	cfg *config.PipelineConfig,
	logger *log.Logger,
) (*Pipeline, error) {
	pipelineCtx, pipelineCancel := context.WithCancel(context.Background())

	sessionManager := session.NewManager(core.SessionDefaultMaxIdleTime)

	pipeline := &Pipeline{
		Config:   cfg,
		Registry: NewRegistry(cfg.Name, logger),
		Sessions: sessionManager,
		Sources:  make(map[string]source.Source),
		Sinks:    make(map[string]sink.Sink),
		Stats:    &PipelineStats{},
		logger:   logger,
		ctx:      pipelineCtx,
		cancel:   pipelineCancel,

		finished: make(chan struct{}),
		swapped:  make(chan struct{}, 1),
	}

	flowProcessor, err := flow.NewFlow(cfg.Flow, logger)
	if err != nil {
		pipelineCancel()
		sessionManager.Stop()
		return nil, fmt.Errorf("failed to create flow processor: %w", err)
	}
	pipeline.flow.Store(flowProcessor)

	if err := pipeline.initializeComponents(); err != nil {
		pipelineCancel()
		sessionManager.Stop()
		return nil, err
	}
	if err := pipeline.resolveAnswers(); err != nil {
		pipelineCancel()
		sessionManager.Stop()
		return nil, err
	}
	pipeline.warnUnlabelled()
	pipeline.warnUnkept()
	pipeline.formats = slices.ContainsFunc(cfg.PluginSinks, func(c config.PluginSinkConfig) bool {
		plugin, _ := config.LookupPlugin("sink", c.Type)
		return plugin.Side != config.Dialer
	})

	return pipeline, nil
}

// warnUnlabelled reports, when built and at each flow swap, a pipeline that
// writes chain peers' entries raw, without the node they came from, for want of
// a format: one that asks for raw means it. The chain sinks carry entries whole
// and lose nothing, the null sink writes none.
func (p *Pipeline) warnUnlabelled() {
	if f := p.Config.Flow; f != nil && f.Format != nil && f.Format.Type != "" {
		return
	}
	peers := slices.ContainsFunc(p.Config.PluginSources, func(c config.PluginSourceConfig) bool {
		plugin, _ := config.LookupPlugin("source", c.Type)
		return plugin.Side == config.ChainListener
	})
	writes := slices.ContainsFunc(p.Config.PluginSinks, func(c config.PluginSinkConfig) bool {
		plugin, _ := config.LookupPlugin("sink", c.Type)
		return plugin.Side != config.Dialer && c.Type != "null"
	})
	if peers && writes {
		p.logger.Warn("msg", "Pipeline writes chain peers' entries in raw format, without the node each came from",
			"pipeline", p.Config.Name,
			"hint", "a txt or json format writes it, as node/source; format type raw, set, is taken as meant")
	}
}

// warnUnkept reports, when built, what a file source reading its files from
// their start costs: an http sink that keeps no replay gets nothing of it, the
// read being over before a browser can open a stream; a chain sink gets all of
// it again at every start and reload, unless the source keeps its places
func (p *Pipeline) warnUnkept() {
	start, again := false, false
	for _, c := range p.Config.PluginSources {
		if c.Type != "file" {
			continue
		}
		if o, err := config.Decode[config.FileSourceOptions]("source", c.Type, c.Config); err == nil && o.From == "start" {
			start, again = true, again || o.PositionFile == ""
		}
	}
	for _, c := range p.Config.PluginSinks {
		plugin, _ := config.LookupPlugin("sink", c.Type)
		if again && plugin.Side == config.Dialer {
			again = false // once a pipeline
			p.logger.Warn("msg", "Files read from their start are sent again whole at every start and reload",
				"pipeline", p.Config.Name,
				"sink", c.ID,
				"hint", "position_file on the file source keeps how far they were sent")
		}
		if !start || c.Type != "http" {
			continue
		}
		if o, err := config.Decode[config.HTTPSinkOptions]("sink", c.Type, c.Config); err == nil && o.ReplayLines == 0 {
			p.logger.Warn("msg", "Files read from their start reach only the http streams already open",
				"pipeline", p.Config.Name,
				"sink", c.ID,
				"hint", "replay_lines=N on the sink gives each new stream the last N entries")
		}
	}
}

// resolveAnswers finds, for each source set to confirm, the sink whose answer
// its batches wait for: the one it names, or the pipeline's only one
func (p *Pipeline) resolveAnswers() error {
	p.answers = map[string]*outlet{}
	for id, src := range p.Sources {
		a, ok := src.(source.Asker)
		if !ok {
			continue
		}
		name, confirms := a.Confirms()
		if !confirms {
			continue
		}
		i := slices.IndexFunc(p.outlets, func(o *outlet) bool { return o.id == name })
		switch {
		case name == "" && len(p.outlets) == 1:
			i = 0
		case name == "":
			return p.part("source", id, errors.New("confirm: several sinks, and confirm_sink names none"))
		case i < 0:
			return p.part("source", id, fmt.Errorf("confirm_sink: no sink %q", name))
		}
		if !p.outlets[i].confirms {
			return p.part("source", id, fmt.Errorf("confirm: sink %q cannot say what became of a batch", p.outlets[i].id))
		}
		p.answers[id] = p.outlets[i]
	}
	return nil
}

func (p *Pipeline) initializeComponents() error {
	if len(p.Config.PluginSources) > 0 {
		for _, srcCfg := range p.Config.PluginSources {
			sessionProxy := session.NewProxy(p.Sessions, srcCfg.ID)

			src, err := p.Registry.CreateSource(
				srcCfg.ID,
				srcCfg.Type,
				srcCfg.Config,
				p.logger,
				sessionProxy,
			)
			if err != nil {
				return p.part("source", srcCfg.ID, err) // the registry names the plugin
			}

			if err := p.initSourceCapabilities(src, srcCfg); err != nil {
				return p.part("source", srcCfg.ID, fmt.Errorf("failed to initiate capabilities for source %s: %w", srcCfg.ID, err))
			}

			p.Sources[srcCfg.ID] = src
		}
	} else {
		return fmt.Errorf("no plugin sources defined")
	}

	if len(p.Config.PluginSinks) > 0 {
		for _, sinkCfg := range p.Config.PluginSinks {
			sessionProxy := session.NewProxy(p.Sessions, sinkCfg.ID)

			snk, err := p.Registry.CreateSink(
				sinkCfg.ID,
				sinkCfg.Type,
				sinkCfg.Config,
				p.logger,
				sessionProxy,
			)
			if err != nil {
				return p.part("sink", sinkCfg.ID, err) // the registry names the plugin
			}

			out := &outlet{id: sinkCfg.ID, sink: snk, logger: p.logger}
			if err := p.initSinkCapabilities(out, sinkCfg); err != nil {
				return p.part("sink", sinkCfg.ID, fmt.Errorf("failed to initiate capabilities for sink %s: %w", sinkCfg.ID, err))
			}

			p.Sinks[sinkCfg.ID] = snk
			p.outlets = append(p.outlets, out)
		}
	} else {
		return fmt.Errorf("no plugin sinks defined")
	}

	return nil
}

// PartError is a source's or sink's error, which names its part for a screen
// to place; its text is the error's own
type PartError struct {
	Pipeline, Role, ID string
	Err                error
}

func (e *PartError) Error() string { return e.Err.Error() }
func (e *PartError) Unwrap() error { return e.Err }

func (p *Pipeline) part(role, id string, err error) error {
	return &PartError{p.Config.Name, role, id, err}
}

func (p *Pipeline) initSourceCapabilities(s source.Source, cfg config.PluginSourceConfig) error {
	var hasTLS, hasAuth bool
	for _, c := range s.Capabilities() {
		switch c {
		case core.CapNetLimit:
			continue
		case core.CapTLS, core.CapProxyTLS:
			hasTLS = true
		case core.CapAuth:
			hasAuth = true

		case core.CapSessionAware:
		case core.CapMultiSession:
			continue

		default:
			return fmt.Errorf("unknown capability type: %s", c)
		}
	}

	if err := checkAuthCapability(hasTLS, hasAuth); err != nil {
		return fmt.Errorf("source %s: %w", cfg.ID, err)
	}

	return nil
}

// checkAuthCapability rejects a plugin that decides on peer identity without a
// transport that verifies one - the decision would rest on an unauthenticated
// claim
func checkAuthCapability(hasTLS, hasAuth bool) error {
	if hasAuth && !hasTLS {
		return fmt.Errorf("capability %q requires %q", core.CapAuth, core.CapTLS)
	}
	return nil
}

func (p *Pipeline) initSinkCapabilities(out *outlet, cfg config.PluginSinkConfig) error {
	var hasTLS, hasAuth bool
	for _, c := range out.sink.Capabilities() {
		switch c {
		case core.CapBackpressure:
			out.backpressure = true
		case core.CapConfirm:
			out.confirms = true

		case core.CapNetLimit:
			continue
		case core.CapTLS, core.CapProxyTLS:
			hasTLS = true
		case core.CapAuth:
			hasAuth = true

		case core.CapSessionAware:
		case core.CapMultiSession:
			continue

		default:
			return fmt.Errorf("unknown capability type: %s", c)
		}
	}

	if err := checkAuthCapability(hasTLS, hasAuth); err != nil {
		return fmt.Errorf("sink %s: %w", cfg.ID, err)
	}

	return nil
}

// run connects the subscribed sources through the flow to the sinks. It
// returns once every source queue has closed, at Stop or at end of input.
func (p *Pipeline) run(ids []string, subscriptions []*core.Queue[core.LogEntry]) {
	defer p.wg.Done()
	defer p.finish()
	defer p.logger.Info("msg", "Pipeline processing loop stopped", "pipeline", p.Config.Name)

	var componentWg sync.WaitGroup
	for i, q := range subscriptions {
		componentWg.Add(1)
		go func() {
			defer componentWg.Done()
			p.process(ids[i], q)
		}()
	}

	// Sinks keep p.ctx until Stop, so the heartbeat ends on its own context
	hbCtx, hbCancel := context.WithCancel(p.ctx)
	beating := make(chan struct{})
	go func() {
		defer close(beating)
		for hbCtx.Err() == nil {
			p.beat(hbCtx)
		}
	}()

	componentWg.Wait()
	hbCancel()
	<-beating
}

// process takes a source's entries through the flow to the sinks, a batch at
// a time, until the source closes its queue and what it held is taken: a
// batch meets one flow and one tap, and costs each sink one hand-off
func (p *Pipeline) process(source string, q *core.Queue[core.LogEntry]) {
	var entries []core.LogEntry
	var events []core.TransportEvent
	for more := true; more; {
		<-q.Ready()
		entries, more = q.Take(entries[:0], core.BatchEntries)
		// A viewer reads the payload, though chain sinks do not
		f, t := p.flow.Load(), p.tap.Load()
		events = events[:0]
		for _, entry := range entries {
			if entry.Receipt.Lost() { // it comes again
				entry.Receipt.Settle(1, false)
				continue
			}
			event, stage, index := f.Process(entry, p.formats || t != nil)
			if t != nil {
				t.Offer(core.Tapped{Pipeline: p.Config.Name, Source: source, Stage: stage, Index: index, Event: event})
			}
			if stage == "" {
				events = append(events, event)
			} else {
				entry.Receipt.Settle(1, true) // left out on purpose
			}
		}
		p.dispatch(events, p.answers[source])
		clear(entries) // nothing of a batch is held while the next is awaited
		clear(events)
	}
}

// beat dispatches the flow's heartbeats until ctx ends or a flow is set
func (p *Pipeline) beat(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	beats := p.flow.Load().StartHeartbeat(ctx) // nil without a heartbeat
	for {
		select {
		case event, ok := <-beats:
			if !ok {
				return
			}
			if t := p.tap.Load(); t != nil {
				t.Offer(core.Tapped{Pipeline: p.Config.Name, Event: event})
			}
			p.dispatch([]core.TransportEvent{event}, nil)
		case <-p.swapped:
			return
		case <-ctx.Done():
			return
		}
	}
}

// SameParts reports whether cfg has the name, sources and sinks the pipeline
// was built with, so that its flow alone may differ, which SetFlow takes
func (p *Pipeline) SameParts(cfg *config.PipelineConfig) bool {
	was, next := *p.Config, *cfg
	was.Flow, next.Flow = nil, nil
	return reflect.DeepEqual(was, next)
}

// SetFlow puts f, built from cfg, in the flow's place: entries take its
// stages from the next one on, its heartbeat replaces the one before, and its
// totals go on from the earlier flow's. One goroutine sets flows at a time.
func (p *Pipeline) SetFlow(cfg *config.FlowConfig, f *flow.Flow) {
	f.Continue(p.flow.Load())
	p.flow.Store(f)
	p.Config.Flow = cfg
	p.warnUnlabelled()
	select {
	case p.swapped <- struct{}{}:
	default:
	}
}

// dispatch offers the events to every sink. A full sink drops them, counted
// for it alone, so it cannot stall its siblings, unless it asks to be waited
// for (core.CapBackpressure), until Stop. Where a peer waits to hear of them,
// answers is the sink that says: it is waited for until the peer gives up, and
// its siblings get what it has.
func (p *Pipeline) dispatch(events []core.TransportEvent, answers *outlet) {
	if len(events) == 0 {
		return
	}
	var had *outlet
	if answers != nil && len(p.outlets) > 1 {
		if events, had = p.confirmed(events, answers), answers; len(events) == 0 {
			return
		}
	}
	asked, until := core.Share(events, len(p.outlets))
	for _, o := range p.outlets {
		if o == had {
			continue
		}
		input, taken := o.sink.Input(), false
		waited := o.confirms && !until.IsZero()
		switch {
		case waited:
			taken = input.PutBy(p.halt, until, events...)
		case o.backpressure:
			taken = input.Put(p.halt, events...)
		default:
			taken = input.Offer(events...)
		}
		switch {
		case taken && o.confirms: // the sink settles them
		case taken:
			core.Settle(events, true)
		case asked && (waited || o.backpressure && p.halted()): // not dropped: sent again
			core.Settle(events, false)
		default: // its queue is full, or it let the pipeline go on without it
			o.drop(len(events))
			core.Settle(events, true)
		}
	}
}

func (p *Pipeline) halted() bool {
	select {
	case <-p.halt:
		return true
	default:
		return false
	}
}

// confirmed hands the events to the sink their peers wait for, waits for it as
// long as they do, and tells each what became of its own. It returns those the
// sink has, their receipts off, for its siblings: a batch that is sent again
// was never theirs, so none gets it twice.
func (p *Pipeline) confirmed(events []core.TransportEvent, answers *outlet) []core.TransportEvent {
	type part struct {
		of        *core.Receipt
		at, n     int
		delivered atomic.Bool
	}
	var parts []*part
	var latest time.Time
	left, done := new(atomic.Int64), make(chan struct{})
	gated := slices.Clone(events)
	for i := 0; i < len(events); {
		pt := &part{of: events[i].Entry.Receipt, at: i, n: 1}
		for i+pt.n < len(events) && events[i+pt.n].Entry.Receipt == pt.of {
			pt.n++
		}
		if i += pt.n; pt.of == nil {
			pt.delivered.Store(true) // nobody waits: its siblings' at the hand-over
		} else {
			left.Add(1)
			gate := pt.of.Gate(pt.n, func(delivered bool) {
				if pt.delivered.Store(delivered); left.Add(-1) == 0 {
					close(done)
				}
			})
			for k := pt.at; k < pt.at+pt.n; k++ {
				gated[k].Entry.Receipt = gate
			}
			if gate.Until.After(latest) {
				latest = gate.Until
			}
		}
		parts = append(parts, pt)
	}
	taken := answers.sink.Input().PutBy(p.halt, latest, gated...)
	if taken && left.Load() > 0 {
		timer := time.NewTimer(time.Until(latest))
		select {
		case <-done:
		case <-timer.C: // what the sink writes later comes again, to it alone
		case <-p.halt:
		}
		timer.Stop()
	}
	rest := events[:0]
	for _, pt := range parts {
		delivered := taken && pt.delivered.Load()
		pt.of.Settle(pt.n, delivered)
		for k := pt.at; delivered && k < pt.at+pt.n; k++ {
			event := events[k]
			event.Entry.Receipt = nil
			rest = append(rest, event)
		}
	}
	return rest
}

// SetTap offers what the flow decides to t from the next entry on; nil stops
func (p *Pipeline) SetTap(t *core.Tap) { p.tap.Store(t) }

func (p *Pipeline) finish() { p.finishedOnce.Do(func() { close(p.finished) }) }

// Finished is closed when every source has ended, or the pipeline shut down.
// Only a finite source (console at end of input) ends without Stop.
func (p *Pipeline) Finished() <-chan struct{} { return p.finished }

// Start starts the sinks before the sources, so the first entry has somewhere to go
func (p *Pipeline) Start() error {
	if !p.running.CompareAndSwap(false, true) {
		return fmt.Errorf("pipeline %s is already running", p.Config.Name)
	}

	p.logger.Info("msg", "Starting pipeline", "pipeline", p.Config.Name)
	p.ctx, p.cancel = context.WithCancel(context.Background())
	p.halt = make(chan struct{})

	for id, s := range p.Sinks {
		if err := s.Start(p.ctx); err != nil {
			return p.part("sink", id, fmt.Errorf("failed to start sink %s: %w", id, err))
		}
	}

	// Subscribed before Start: a source publishes from its first entry on. One
	// loop keeps ids beside their queues; map order differs between loops.
	ids := make([]string, 0, len(p.Sources))
	subscriptions := make([]*core.Queue[core.LogEntry], 0, len(p.Sources))
	for id, src := range p.Sources {
		if p.answers[id] != nil {
			src.(source.Asker).Ask()
		}
		ids, subscriptions = append(ids, id), append(subscriptions, src.Subscribe())
	}
	// The run loop first: a source failing to start leaves what those started
	// before it published to the sinks, which Stop drains it to
	p.Stats.StartTime = time.Now()
	p.wg.Add(1)
	go p.run(ids, subscriptions)
	for id, src := range p.Sources {
		if err := src.Start(); err != nil {
			return p.part("source", id, fmt.Errorf("failed to start source %s: %w", id, err))
		}
	}

	return nil
}

// Stop stops the sources, lets the run loop drain, then stops the sinks, so
// entries in flight reach them
func (p *Pipeline) Stop() error {
	if !p.running.CompareAndSwap(true, false) {
		return fmt.Errorf("pipeline %s is not running", p.Config.Name)
	}

	p.logger.Info("msg", "Stopping pipeline", "pipeline", p.Config.Name)
	close(p.halt)

	var sourceWg sync.WaitGroup
	for _, src := range p.Sources {
		sourceWg.Add(1)
		go func(s source.Source) {
			defer sourceWg.Done()
			s.Stop()
		}(src)
	}
	sourceWg.Wait()

	p.wg.Wait()

	var sinkWg sync.WaitGroup
	for _, s := range p.Sinks {
		sinkWg.Add(1)
		go func(snk sink.Sink) {
			defer sinkWg.Done()
			snk.Stop()
		}(s)
	}
	sinkWg.Wait()
	for _, src := range p.Sources {
		if k, ok := src.(source.Keeper); ok {
			k.Keep()
		}
	}
	for _, o := range p.outlets {
		o.tell()
	}
	p.cancel()

	p.logger.Info("msg", "Pipeline stopped", "pipeline", p.Config.Name)
	return nil
}

// Shutdown stops the pipeline for good, with its session manager
func (p *Pipeline) Shutdown() {
	p.logger.Info("msg", "Shutting down pipeline",
		"component", "pipeline",
		"pipeline", p.Config.Name)

	if p.running.Load() {
		if err := p.Stop(); err != nil {
			p.logger.Error("msg", "Error stopping pipeline during shutdown", "error", err)
		}
	}

	if p.Sessions != nil {
		p.Sessions.Stop()
	}
	p.finish() // a pipeline that never started has no run loop to close it

	p.logger.Info("msg", "Pipeline shutdown complete",
		"component", "pipeline",
		"pipeline", p.Config.Name)
}

func (p *Pipeline) GetStats() map[string]any {
	// Sources and sinks may be partly stopped while the service shuts down
	defer func() {
		if r := recover(); r != nil {
			p.logger.Error("msg", "Panic getting pipeline stats",
				"pipeline", p.Config.Name,
				"panic", r)
		}
	}()

	sources := make([]map[string]any, 0, len(p.Sources))
	for _, src := range p.Sources {
		if src == nil {
			continue
		}
		s := src.GetStats()
		sources = append(sources, map[string]any{
			"id":              s.ID,
			"type":            s.Type,
			"total_entries":   s.TotalEntries,
			"dropped_entries": s.DroppedEntries,
			"start_time":      s.StartTime,
			"last_entry_time": s.LastEntryTime,
			"details":         s.Details,
		})
	}

	// A sink's dropped_entries are those dispatch dropped for it, its input
	// full; the pipeline's total_dropped_by_sink is their sum
	sinks := make([]map[string]any, 0, len(p.outlets))
	var droppedBySink uint64
	for _, o := range p.outlets {
		s, dropped := o.sink.GetStats(), o.dropped.Load()
		droppedBySink += dropped
		sinks = append(sinks, map[string]any{
			"id":                 o.id,
			"type":               s.Type,
			"total_processed":    s.TotalProcessed,
			"dropped_entries":    dropped,
			"active_connections": s.ActiveConnections,
			"start_time":         s.StartTime,
			"last_processed":     s.LastProcessed,
			"details":            s.Details,
		})
	}

	// The flow's totals go on across a SetFlow; its filters' start over
	flowStats := p.flow.Load().GetStats()
	totalProcessed, _ := flowStats["total_processed"].(uint64)
	totalFiltered, _ := flowStats["total_filtered"].(uint64)

	var uptime int
	if p.running.Load() && !p.Stats.StartTime.IsZero() {
		uptime = int(time.Since(p.Stats.StartTime).Seconds())
	}

	return map[string]any{
		"name":                  p.Config.Name,
		"running":               p.running.Load(),
		"uptime_seconds":        uptime,
		"total_processed":       totalProcessed,
		"total_filtered":        totalFiltered,
		"total_dropped_by_sink": droppedBySink,
		"source_count":          len(p.Sources),
		"sources":               sources,
		"sink_count":            len(p.Sinks),
		"sinks":                 sinks,
		"flow":                  flowStats,
	}
}
