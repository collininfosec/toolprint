// Package inventory enumerates the tooling installed on this machine and joins
// it against hand-authored descriptions.
//
// The design principle, in one line: enumeration is derived, annotation is
// authored, and the gap between them is the product. Probes discover what is
// installed and may be re-run or thrown away at will. The catalog holds prose a
// machine cannot regenerate and is never written by a probe. Joining them yields
// three states, of which the interesting one is "installed but nobody has said
// what it's for".
//
// See docs/inventory-spec.md.
package inventory

import (
	"sort"
	"strings"
)

// Item is one enumerated thing. Probes produce these; they are never hand-edited
// and carry no opinion about what the thing is *for*.
type Item struct {
	Source      string `json:"source"`
	Key         string `json:"key"`
	Name        string `json:"name"`
	Version     string `json:"version,omitempty"`
	Path        string `json:"path,omitempty"`
	InstalledAt string `json:"installed_at,omitempty"` // YYYY-MM-DD
	Provenance  string `json:"provenance,omitempty"`   // see the Prov* constants
	Origin      string `json:"origin,omitempty"`       // command or owner that explains it
	Owner       string `json:"owner,omitempty"`        // parent package, for console scripts
	// Commands are the names this item is actually invoked by, when they differ
	// from Name — ripgrep ships `rg`, bind-utils ships `dig`. Derived, like the
	// rest of Item. Usage ranking is blind to such a package without them.
	Commands []string `json:"commands,omitempty"`
}

// Provenance tiers, strongest first. They let the UI rank confident discoveries
// above speculative ones rather than presenting one undifferentiated list.
const (
	// ProvDirect: we have proof of intent — the thing was named on a command
	// line, e.g. `dnf install -y postgresql`.
	ProvDirect = "direct"
	// ProvFlagged: the package manager considers it user-installed and it is a
	// dependency leaf, but no command line names it. Real, but inferred.
	ProvFlagged = "flagged"
	// ProvPresent: it simply exists on disk somewhere we look. No intent signal.
	ProvPresent = "present"
)

// ID is the catalog key. It must stay stable across probe implementations: a
// probe that changes how it derives Key orphans every annotation for its source.
// Key off the most durable identifier available (package name, app id, basename)
// and never off a version, a path prefix, or a display name.
func (i Item) ID() string { return i.Source + ":" + i.Key }

// Annotation is the human half — authored, never generated. Losing this file
// loses knowledge that cannot be recovered from the system.
type Annotation struct {
	Purpose  string   `json:"purpose"`
	Category string   `json:"category,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	// Hide marks known noise (transitive libs a leaf-filter couldn't exclude).
	// Deciding this once is the whole point of having a durable catalog.
	Hide bool `json:"hide,omitempty"`
	// Pinned keeps an entry listed even when nothing enumerates it — for tools
	// that are genuinely present but that no probe can see.
	Pinned bool `json:"pinned,omitempty"`
	// Favorite is the authored override for usage ranking. A computed score is a
	// guess about what matters; this is a statement. It therefore sorts above
	// every score, and it is the only usage-related field the catalog holds.
	Favorite bool `json:"favorite,omitempty"`
}

// Entry states.
const (
	StateDocumented   = "documented"   // enumerated and annotated
	StateUndocumented = "undocumented" // enumerated, nobody has written what it is — the work queue
	StateOrphaned     = "orphaned"     // annotated but no longer enumerated — uninstalled
)

// Entry is the join of an Item and its Annotation.
type Entry struct {
	Item
	Annotation
	ID    string `json:"id"`
	State string `json:"state"`
	// Usage is derived and attached after the join by ApplyUsage, keeping Join
	// itself a pure function of items and catalog.
	Usage Usage `json:"usage"`
}

// SourceReport records how one probe fared. Err is carried per-source so a
// single broken prober degrades one section instead of the whole inventory.
type SourceReport struct {
	Source string `json:"source"`
	Count  int    `json:"count"`
	Err    string `json:"err,omitempty"`
	Stale  bool   `json:"stale,omitempty"` // served from snapshot because the probe failed
}

// Inventory is a completed collection joined against the catalog.
type Inventory struct {
	Entries   []Entry        `json:"entries"`
	Sources   []SourceReport `json:"sources"`
	Counts    map[string]int `json:"counts"` // by state
	Collected string         `json:"collected"`
}

// Join merges enumerated items with authored annotations into the three states.
//
// Hidden entries are retained rather than dropped: the UI filters them, but a
// caller that needs to know what was suppressed can still see it. Dropping them
// here would make "hide" indistinguishable from "never discovered".
func Join(items []Item, cat *Catalog) []Entry {
	entries := make([]Entry, 0, len(items))
	seen := make(map[string]bool, len(items))

	for _, it := range items {
		id := it.ID()
		seen[id] = true
		e := Entry{Item: it, ID: id, State: StateUndocumented}
		if a, ok := cat.Get(id); ok {
			e.Annotation = a
			// An annotation with no prose is a placeholder, not documentation.
			// Only Hide counts on its own: it is a deliberate decision about the
			// item even though it says nothing about its purpose.
			if strings.TrimSpace(a.Purpose) != "" || a.Hide {
				e.State = StateDocumented
			}
		}
		entries = append(entries, e)
	}

	// Anything annotated that nothing enumerated has been uninstalled — unless
	// it is pinned, in which case the human has asserted it exists anyway.
	for id, a := range cat.All() {
		if seen[id] {
			continue
		}
		src, key, _ := strings.Cut(id, ":")
		e := Entry{
			Item:       Item{Source: src, Key: key, Name: key},
			Annotation: a,
			ID:         id,
			State:      StateOrphaned,
		}
		if a.Pinned {
			e.State = StateDocumented
		}
		entries = append(entries, e)
	}

	sortEntries(entries)
	return entries
}

// sortEntries orders by source, then name, case-insensitively — a stable order
// so diffs between collections are readable.
func sortEntries(e []Entry) {
	sort.SliceStable(e, func(a, b int) bool {
		if e[a].Source != e[b].Source {
			return e[a].Source < e[b].Source
		}
		na, nb := strings.ToLower(e[a].Name), strings.ToLower(e[b].Name)
		if na != nb {
			return na < nb
		}
		return e[a].Key < e[b].Key
	})
}

// CountStates tallies entries by state. Two categories are pulled out of the
// undocumented count because neither represents outstanding work:
//
//	hidden — a human already decided this is noise
//	owned  — a console script belonging to a package that is itself the real
//	         item; describing `frida-ps` separately from `frida-tools` is busywork
//
// Leaving these in would inflate the work queue with ~45 entries nobody should
// ever write prose for, and a queue that can't reach zero gets ignored.
func CountStates(entries []Entry) map[string]int {
	c := map[string]int{StateDocumented: 0, StateUndocumented: 0, StateOrphaned: 0, "hidden": 0, "owned": 0}
	for _, e := range entries {
		switch {
		case e.Hide:
			c["hidden"]++
		case e.Owner != "" && e.State == StateUndocumented:
			c["owned"]++
		default:
			c[e.State]++
		}
	}
	return c
}
