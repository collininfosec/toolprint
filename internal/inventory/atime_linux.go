//go:build linux

package inventory

import (
	"os"
	"syscall"
	"time"
)

// accessTime returns a path's last-access time.
//
// /home is btrfs mounted relatime, so atime advances at most once per 24h. That
// makes it useless for counting and good for recency, which is exactly how the
// blend uses it: capped, and only ever as a tiebreak against the frequency
// signals. It is also the only signal that covers every enumerated item for free.
func accessTime(path string) (time.Time, bool) {
	if path == "" {
		return time.Time{}, false
	}
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(st.Atim.Sec, st.Atim.Nsec), true
}
