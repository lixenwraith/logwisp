package source

import (
	"time"

	"github.com/lixenwraith/logwisp/internal/core"
)

// Source represents an input data stream for log entries
type Source interface {
	// Capabilities returns a slice of supported Source capabilities
	Capabilities() []core.Capability

	// Subscribe returns a queue the source publishes its entries to, a
	// batch at a time, and closes when it has no more
	Subscribe() *core.Queue[core.LogEntry]

	// Start begins reading from the source
	Start() error

	// Stop gracefully shuts down the source
	Stop()

	// GetStats returns the source's statistics
	GetStats() SourceStats
}

// Asker is a source whose peer can wait for what became of the entries it sent
type Asker interface {
	// Confirms is whether the source is set to have it wait, and for which sink
	// by its id, "" where the pipeline has one
	Confirms() (sink string, confirms bool)

	// Ask has the entries carry receipts: the pipeline calls it before Start
	// where that sink can say (core.CapConfirm)
	Ask()
}

// Keeper is a source that keeps on disk how far its input was delivered
type Keeper interface {
	// Keep records the last of it: the pipeline calls it after Stop, once its
	// sinks have stopped and settled every receipt
	Keep()
}

// SourceStats contains statistics about a source
type SourceStats struct {
	ID             string
	Type           string
	TotalEntries   uint64
	DroppedEntries uint64
	StartTime      time.Time
	LastEntryTime  time.Time
	Details        map[string]any
}

// ExtractLogLevel returns the level the first word naming one marks, or ""
func ExtractLogLevel(line string) string {
	level, _, _ := core.LevelWord(line, "")
	return level
}
