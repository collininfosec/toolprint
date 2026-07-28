//go:build !linux

package inventory

import "time"

// accessTime is Linux-only. This cockpit drives user systemd units, so it does
// not run anywhere else; the stub exists so the package still builds under
// `GOOS=darwin go vet` and the ranking simply loses its recency signal.
func accessTime(path string) (time.Time, bool) { return time.Time{}, false }
