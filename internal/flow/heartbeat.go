package flow

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"time"

	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/format"

	"github.com/lixenwraith/log"
	"github.com/lixenwraith/log/formatter"
)

type HeartbeatGenerator struct {
	config    *config.HeartbeatConfig
	formatter format.Formatter // Use flow's formatter
	logger    *log.Logger
	beatCount atomic.Uint64
	lastBeat  core.AtomicTime
}

func NewHeartbeatGenerator(cfg *config.HeartbeatConfig, formatter format.Formatter, logger *log.Logger) (*HeartbeatGenerator, error) {
	if cfg == nil || !cfg.Enabled {
		return nil, nil
	}
	cfg = new(*cfg) // settled as a copy: the configuration keeps the keys set
	if err := config.Settle(cfg); err != nil {
		return nil, err
	}

	hg := &HeartbeatGenerator{
		config:    cfg,
		formatter: formatter,
		logger:    logger,
	}
	return hg, nil
}

func (hg *HeartbeatGenerator) Start(ctx context.Context) <-chan core.TransportEvent {
	ch := make(chan core.TransportEvent)

	go func() {
		defer close(ch)

		ticker := time.NewTicker(time.Duration(hg.config.IntervalMS) * time.Millisecond)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case t := <-ticker.C:
				event := hg.generateHeartbeat(t)
				select {
				case ch <- event:
					hg.beatCount.Add(1)
					hg.lastBeat.Store(t)
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	return ch
}

func (hg *HeartbeatGenerator) generateHeartbeat(t time.Time) core.TransportEvent {
	entry := core.LogEntry{
		Time:    t,
		Source:  "heartbeat",
		Level:   "INFO",
		Message: "heartbeat",
	}

	if hg.config.IncludeStats {
		fields := map[string]any{
			"type":       "heartbeat",
			"beat_count": hg.beatCount.Load(),
		}

		if last := hg.lastBeat.Load(); !last.IsZero() {
			fields["interval_ms"] = t.Sub(last).Milliseconds()
		}

		fieldsJSON, _ := json.Marshal(fields)
		entry.Fields = fieldsJSON
	}

	var payload []byte
	var err error

	if adapter, ok := hg.formatter.(*format.FormatterAdapter); ok {
		// The formatter shows a timestamp unless told otherwise
		customFlags := formatter.FlagDefault
		if !hg.config.IncludeTimestamp {
			customFlags = formatter.FlagShowLevel | formatter.FlagNoTimestamp
		}
		payload, err = adapter.FormatWithFlags(entry, customFlags)
	} else {
		payload, err = hg.formatter.Format(entry)
	}
	if err != nil {
		hg.logger.Error("msg", "Failed to format heartbeat",
			"error", err)
		payload = []byte("heartbeat: " + t.Format(time.RFC3339) + "\n")
	}

	return core.TransportEvent{
		Time:    t,
		Payload: payload,
		Entry:   entry, // heartbeats traverse chain links as structured entries
	}
}

func (hg *HeartbeatGenerator) IntervalMS() int64 {
	return hg.config.IntervalMS
}
