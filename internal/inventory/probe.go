package inventory

import (
	"context"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
)

// Probe enumerates one install method. Probes are read-only: they never mutate
// the system and never touch the catalog.
type Probe interface {
	Source() string
	Enumerate(ctx context.Context) ([]Item, error)
}

// probeTimeout bounds a single probe. dnf is seconds-slow and npm can hang on a
// broken global prefix; neither should be able to stall a collection.
const probeTimeout = 45 * time.Second

// Collector runs probes concurrently and merges their results.
type Collector struct {
	Probes []Probe
	// Previous is the last good collection, used to hold a source's items steady
	// when its probe fails. Without this, a transient `dnf` failure would empty
	// the rpm source, flip ~80 entries to "orphaned", and invite a human to
	// delete perfectly good annotations. A dead probe must look like a dead
	// probe, never like a mass uninstall.
	Previous []Item
}

// Collect enumerates every probe. It returns items plus a per-source report; a
// failing probe degrades only its own source.
func (c *Collector) Collect(ctx context.Context) ([]Item, []SourceReport) {
	type result struct {
		source string
		items  []Item
		err    error
	}

	results := make([]result, len(c.Probes))
	var wg sync.WaitGroup
	for i, p := range c.Probes {
		wg.Add(1)
		go func(i int, p Probe) {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			items, err := p.Enumerate(pctx)
			results[i] = result{source: p.Source(), items: items, err: err}
		}(i, p)
	}
	wg.Wait()

	prevBySource := map[string][]Item{}
	for _, it := range c.Previous {
		prevBySource[it.Source] = append(prevBySource[it.Source], it)
	}

	var all []Item
	var reports []SourceReport
	for _, r := range results {
		rep := SourceReport{Source: r.source}
		items := r.items
		if r.err != nil {
			rep.Err = r.err.Error()
			// Fall back to the previous good result for this source only.
			if prev, ok := prevBySource[r.source]; ok && len(prev) > 0 {
				items = prev
				rep.Stale = true
			} else {
				items = nil
			}
		}
		rep.Count = len(items)
		all = append(all, items...)
		reports = append(reports, rep)
	}
	sort.Slice(reports, func(i, j int) bool { return reports[i].Source < reports[j].Source })
	return dedupe(all), reports
}

// dedupe keeps the first item per ID. Order within a source is probe-defined;
// across sources IDs cannot collide because the source is part of the ID.
func dedupe(items []Item) []Item {
	seen := map[string]bool{}
	out := make([]Item, 0, len(items))
	for _, it := range items {
		id := it.ID()
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, it)
	}
	return out
}

// run executes a command and returns stdout. Probes use this rather than
// CombinedOutput so that a tool's warnings on stderr don't corrupt parsed output.
func run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.Output()
	return string(out), err
}

// lines splits command output into non-empty trimmed lines.
func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// have reports whether a binary exists, so a probe for a tool this machine
// doesn't use (cargo, snap) can report "nothing" instead of an error.
func have(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}
