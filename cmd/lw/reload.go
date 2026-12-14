package main

import (
	"strings"

	lconfig "github.com/lixenwraith/config"
)

// collectConfigChanges folds the queued hints into one snapshot read. Error
// events describe an unpublished edit and must not restart a healthy service.
func collectConfigChanges(first string, changes <-chan string) bool {
	changed := reportConfigEvent(first)
	// Bound the drain to the currently queued events so a busy writer cannot
	// starve signal handling. Later events remain queued for the next iteration.
	for remaining := len(changes); remaining > 0; remaining-- {
		select {
		case event, ok := <-changes:
			if !ok {
				return changed
			}
			changed = reportConfigEvent(event) || changed
		default:
			return changed
		}
	}
	return changed
}

func reportConfigEvent(event string) bool {
	// An edit the loader refused reads as a signal's refused reload: the prior configuration stays
	if problems, refused := strings.CutPrefix(event, lconfig.EventReloadError+":"); refused {
		logger.Error("msg", "Failed to read reload configuration", "error", problems, "action", "keeping current service")
		return false
	}
	switch event {
	case lconfig.EventPermissionsChanged:
		// The mode is news of its own: an edit that came with it has its own events
		logger.Warn("msg", "Configuration file mode changed", "action", "its content still applies")
		return false
	case lconfig.EventFileDeleted, lconfig.EventReloadTimeout:
		logger.Warn("msg", "Configuration update not applied", "event", event, "action", "keeping current service")
		return false
	}
	return event != ""
}
