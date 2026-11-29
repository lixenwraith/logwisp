package flow

import (
	"sync/atomic"

	"github.com/lixenwraith/logwisp/internal/config"
	"github.com/lixenwraith/logwisp/internal/core"
	"github.com/lixenwraith/logwisp/internal/tokenbucket"

	"github.com/lixenwraith/log"
)

type RateLimiter struct {
	bucket *tokenbucket.TokenBucket
	policy config.RateLimitPolicy
	logger *log.Logger

	maxEntrySizeBytes  int64
	droppedBySizeCount atomic.Uint64
	droppedCount       atomic.Uint64
}

func NewRateLimiter(cfg config.RateLimitConfig, logger *log.Logger) (*RateLimiter, error) {
	if err := config.Settle(&cfg); err != nil {
		return nil, err
	}
	if cfg.EntriesPerSecond == 0 {
		return nil, nil // off
	}
	burst := cfg.BurstEntries
	if burst == 0 {
		burst = cfg.EntriesPerSecond
	}
	policy := config.PolicyPass
	if cfg.Policy == "drop" {
		policy = config.PolicyDrop
	}

	l := &RateLimiter{
		bucket:            tokenbucket.New(burst, cfg.EntriesPerSecond),
		policy:            policy,
		logger:            logger,
		maxEntrySizeBytes: cfg.MaxEntrySizeBytes,
	}

	return l, nil
}

func (l *RateLimiter) Allow(entry core.LogEntry) bool {
	if l == nil || l.policy == config.PolicyPass {
		return true
	}

	if l.maxEntrySizeBytes > 0 && entry.RawSize > l.maxEntrySizeBytes {
		l.droppedBySizeCount.Add(1)
		return false
	}
	if l.bucket.Allow() {
		return true
	}
	l.droppedCount.Add(1)
	return false
}

func (l *RateLimiter) GetStats() map[string]any {
	if l == nil {
		return map[string]any{
			"enabled": false,
		}
	}

	stats := map[string]any{
		"enabled":               true,
		"entries_per_second":    l.bucket.Rate(),
		"burst_entries":         l.bucket.Capacity(),
		"dropped_total":         l.droppedCount.Load(),
		"dropped_by_size_total": l.droppedBySizeCount.Load(),
		"policy":                policyString(l.policy),
		"max_entry_size_bytes":  l.maxEntrySizeBytes,
		"available_tokens":      l.bucket.Tokens(),
	}
	return stats
}

func policyString(p config.RateLimitPolicy) string {
	switch p {
	case config.PolicyDrop:
		return "drop"
	case config.PolicyPass:
		return "pass"
	default:
		return "unknown"
	}
}
