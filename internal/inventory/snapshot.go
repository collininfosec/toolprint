package inventory

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// Snapshot is the last completed collection. It is a disposable cache: deleting
// it costs one re-collection and nothing else. Its one real job is feeding
// Collector.Previous so a failing probe holds its source steady instead of
// looking like a mass uninstall.
type Snapshot struct {
	Items   []Item         `json:"items"`
	Sources []SourceReport `json:"sources"`
	// Usage is cached here rather than recomputed per request: the scan reads
	// ~240 MB of transcripts, which is fine once per collection and absurd on
	// every page load. Keyed by Item.ID().
	Usage     map[string]Usage `json:"usage,omitempty"`
	Collected string           `json:"collected"`
}

func SnapshotPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "toolprint", "inventory-snapshot.json")
}

func LoadSnapshot(path string) (*Snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func SaveSnapshot(path string, s *Snapshot) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// Collect runs every probe, joins the result against the catalog, and returns a
// complete Inventory. The snapshot (if any) is used only as a fallback for
// probes that fail.
func Collect(ctx context.Context, home string, cfg Config, cat *Catalog, prev *Snapshot) (Inventory, *Snapshot) {
	c := &Collector{Probes: ProbesFromConfig(home, cfg)}
	if prev != nil {
		c.Previous = prev.Items
	}
	items, reports := c.Collect(ctx)
	now := Now()
	stamp := now.Format(time.RFC3339)

	usage := NewUsageScanner(home, now, cfg.Usage).Scan(ctx, items)

	entries := Join(items, cat)
	ApplyUsage(entries, usage)
	inv := Inventory{
		Entries:   entries,
		Sources:   reports,
		Counts:    CountStates(entries),
		Collected: stamp,
	}
	return inv, &Snapshot{Items: items, Sources: reports, Usage: usage, Collected: stamp}
}

// FromSnapshot rebuilds an Inventory from a stored snapshot without touching the
// system. This is what the HTTP layer serves: joining ~220 items against the
// catalog is microseconds, while re-running the probes is seconds.
func FromSnapshot(snap *Snapshot, cat *Catalog) Inventory {
	if snap == nil {
		snap = &Snapshot{}
	}
	entries := Join(snap.Items, cat)
	ApplyUsage(entries, snap.Usage)
	return Inventory{
		Entries:   entries,
		Sources:   snap.Sources,
		Counts:    CountStates(entries),
		Collected: snap.Collected,
	}
}
