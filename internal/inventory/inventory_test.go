package inventory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func mkCatalog(t *testing.T, ann map[string]Annotation) *Catalog {
	t.Helper()
	c := NewCatalog(filepath.Join(t.TempDir(), "cat.json"))
	if err := c.Load(); err != nil {
		t.Fatal(err)
	}
	for id, a := range ann {
		c.Set(id, a)
	}
	return c
}

func byID(entries []Entry) map[string]Entry {
	m := map[string]Entry{}
	for _, e := range entries {
		m[e.ID] = e
	}
	return m
}

func TestJoinStates(t *testing.T) {
	items := []Item{
		{Source: "rpm", Key: "nmap", Name: "nmap"},
		{Source: "rpm", Key: "ripgrep", Name: "ripgrep"},
		{Source: "rpm", Key: "clang19-libs", Name: "clang19-libs"},
		{Source: "localbin", Key: "frida-ps", Name: "frida-ps", Owner: "frida_tools"},
	}
	cat := mkCatalog(t, map[string]Annotation{
		"rpm:nmap":         {Purpose: "Network mapping"},
		"rpm:clang19-libs": {Hide: true},
		"rpm:uninstalled":  {Purpose: "Was here once"},
		"pip:frida-tools":  {Purpose: "No probe sees this", Pinned: true},
	})

	got := byID(Join(items, cat))

	for _, tc := range []struct{ id, want string }{
		{"rpm:nmap", StateDocumented},         // enumerated + described
		{"rpm:ripgrep", StateUndocumented},    // enumerated, no prose — the work queue
		{"rpm:clang19-libs", StateDocumented}, // Hide alone resolves an item
		{"rpm:uninstalled", StateOrphaned},    // described but gone
		{"pip:frida-tools", StateDocumented},  // pinned: asserted to exist anyway
		{"localbin:frida-ps", StateUndocumented},
	} {
		if e, ok := got[tc.id]; !ok {
			t.Errorf("%s missing from join", tc.id)
		} else if e.State != tc.want {
			t.Errorf("%s state = %q, want %q", tc.id, e.State, tc.want)
		}
	}

	// An orphaned entry must keep its prose so a human can decide to delete it.
	if p := got["rpm:uninstalled"].Purpose; p != "Was here once" {
		t.Errorf("orphan lost its description: %q", p)
	}
}

// A blank annotation is a placeholder, not documentation — otherwise saving an
// empty form would mark an item done and hide it from the queue forever.
func TestJoinEmptyPurposeIsNotDocumented(t *testing.T) {
	cat := mkCatalog(t, nil)
	cat.Set("rpm:x", Annotation{Category: "Some section"}) // category, no prose
	got := byID(Join([]Item{{Source: "rpm", Key: "x"}}, cat))
	if s := got["rpm:x"].State; s != StateUndocumented {
		t.Errorf("state = %q, want %q", s, StateUndocumented)
	}
}

func TestCountStatesExcludesNonWork(t *testing.T) {
	entries := []Entry{
		{ID: "a", State: StateDocumented},
		{ID: "b", State: StateUndocumented},
		{ID: "c", State: StateUndocumented, Item: Item{Owner: "frida_tools"}},
		{ID: "d", State: StateUndocumented, Annotation: Annotation{Hide: true}},
		{ID: "e", State: StateOrphaned},
	}
	c := CountStates(entries)
	// Only "b" is real outstanding work: owned and hidden are already resolved.
	if c[StateUndocumented] != 1 {
		t.Errorf("undocumented = %d, want 1 (owned and hidden must not inflate it)", c[StateUndocumented])
	}
	if c["owned"] != 1 || c["hidden"] != 1 || c[StateDocumented] != 1 || c[StateOrphaned] != 1 {
		t.Errorf("buckets wrong: %+v", c)
	}
}

func TestCatalogRoundTripAndDelete(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "cat.json")
	c := NewCatalog(path)
	if err := c.Load(); err != nil {
		t.Fatalf("loading a missing catalog must succeed: %v", err)
	}
	c.Set("rpm:nmap", Annotation{Purpose: "scan", Tags: []string{"recon"}})
	c.Set("rpm:tmp", Annotation{Purpose: "temp"})
	c.Set("rpm:tmp", Annotation{}) // clearing every field removes the record
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}

	got := NewCatalog(path)
	if err := got.Load(); err != nil {
		t.Fatal(err)
	}
	if got.Len() != 1 {
		t.Errorf("len = %d, want 1 (empty annotation should delete)", got.Len())
	}
	a, ok := got.Get("rpm:nmap")
	if !ok || a.Purpose != "scan" || len(a.Tags) != 1 {
		t.Errorf("round trip lost data: %+v ok=%v", a, ok)
	}
	// All() must be a copy; mutating it must not affect the catalog.
	all := got.All()
	delete(all, "rpm:nmap")
	if got.Len() != 1 {
		t.Error("All() exposed internal state")
	}
}

// --- the invariant that matters most ----------------------------------------

type fakeProbe struct {
	src   string
	items []Item
	err   error
}

func (f fakeProbe) Source() string { return f.src }
func (f fakeProbe) Enumerate(context.Context) ([]Item, error) {
	return f.items, f.err
}

// A probe that fails must degrade its own source only, and must reuse the last
// known-good items. If it returned nothing instead, every entry for that source
// would flip to "orphaned" and a human working the queue would be invited to
// delete good descriptions because `dnf` happened to be busy.
func TestFailingProbeDoesNotLookLikeMassUninstall(t *testing.T) {
	prev := []Item{
		{Source: "rpm", Key: "nmap"},
		{Source: "rpm", Key: "ripgrep"},
		{Source: "gobin", Key: "nuclei"},
	}
	c := &Collector{
		Probes: []Probe{
			fakeProbe{src: "rpm", err: errors.New("dnf is locked")},
			fakeProbe{src: "gobin", items: []Item{{Source: "gobin", Key: "nuclei"}}},
		},
		Previous: prev,
	}
	items, reports := c.Collect(context.Background())

	if len(items) != 3 {
		t.Fatalf("got %d items, want 3 (2 held from snapshot + 1 live)", len(items))
	}
	var rpmRep SourceReport
	for _, r := range reports {
		if r.Source == "rpm" {
			rpmRep = r
		}
	}
	if rpmRep.Err == "" || !rpmRep.Stale || rpmRep.Count != 2 {
		t.Errorf("rpm report = %+v; want an error, Stale=true, Count=2", rpmRep)
	}

	// And the join must show them as documented, not orphaned.
	cat := mkCatalog(t, map[string]Annotation{"rpm:nmap": {Purpose: "scan"}})
	got := byID(Join(items, cat))
	if s := got["rpm:nmap"].State; s != StateDocumented {
		t.Errorf("a probe outage turned rpm:nmap into %q", s)
	}
}

// With no snapshot to fall back on, a failed probe must report empty rather than
// silently succeeding with zero items.
func TestFailingProbeWithoutSnapshot(t *testing.T) {
	c := &Collector{Probes: []Probe{fakeProbe{src: "rpm", err: errors.New("boom")}}}
	items, reports := c.Collect(context.Background())
	if len(items) != 0 {
		t.Errorf("got %d items, want 0", len(items))
	}
	if len(reports) != 1 || reports[0].Err == "" || reports[0].Stale {
		t.Errorf("report = %+v; want an error and Stale=false", reports)
	}
}

func TestDedupeKeepsFirst(t *testing.T) {
	items := dedupe([]Item{
		{Source: "rpm", Key: "a", Version: "1"},
		{Source: "rpm", Key: "a", Version: "2"},
		{Source: "gobin", Key: "a"}, // same key, different source: not a duplicate
	})
	if len(items) != 2 {
		t.Fatalf("got %d, want 2", len(items))
	}
	if items[0].Version != "1" {
		t.Errorf("kept the wrong duplicate: %+v", items[0])
	}
}

// --- probes ------------------------------------------------------------------

func TestDirProbeModes(t *testing.T) {
	root := t.TempDir()
	write := func(name string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
	}
	write("binary", 0o755)
	write("notes.md", 0o644)
	write("helper.py", 0o644) // script by extension, no +x
	write("output.log", 0o644)
	os.Mkdir(filepath.Join(root, "clone"), 0o755)
	os.Mkdir(filepath.Join(root, "__pycache__"), 0o755)

	names := func(mode DirMode) map[string]bool {
		items, err := DirProbe{Name: "s", Root: root, Mode: mode}.Enumerate(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, i := range items {
			m[i.Key] = true
		}
		return m
	}

	if n := names(ModeExecutables); !n["binary"] || n["notes.md"] || n["clone"] {
		t.Errorf("ModeExecutables = %v", n)
	}
	if n := names(ModeEntries); !n["clone"] || !n["notes.md"] || n["__pycache__"] {
		t.Errorf("ModeEntries = %v", n)
	}
	// ModeScripts is what keeps build detritus out of the first-party script list.
	n := names(ModeScripts)
	if !n["binary"] || !n["helper.py"] {
		t.Errorf("ModeScripts dropped a real script: %v", n)
	}
	if n["notes.md"] || n["output.log"] || n["clone"] || n["__pycache__"] {
		t.Errorf("ModeScripts admitted detritus: %v", n)
	}
}

func TestDirProbeMissingRootIsNotAnError(t *testing.T) {
	items, err := DirProbe{Name: "s", Root: "/nonexistent/xyz", Mode: ModeEntries}.
		Enumerate(context.Background())
	if err != nil || len(items) != 0 {
		t.Errorf("missing root: items=%d err=%v; want 0, nil", len(items), err)
	}
}

func TestConsoleScriptOwners(t *testing.T) {
	home := t.TempDir()
	dist := filepath.Join(home, ".local", "lib", "python3.14", "site-packages", "frida_tools-14.10.4.dist-info")
	if err := os.MkdirAll(dist, 0o755); err != nil {
		t.Fatal(err)
	}
	record := "../../../bin/frida-ps,sha256=x,10\n" +
		"../../../bin/frida-trace,sha256=y,10\n" +
		"frida_tools/__init__.py,sha256=z,10\n"
	if err := os.WriteFile(filepath.Join(dist, "RECORD"), []byte(record), 0o644); err != nil {
		t.Fatal(err)
	}

	owners := consoleScriptOwners(home)
	if owners["frida-ps"] != "frida_tools" || owners["frida-trace"] != "frida_tools" {
		t.Errorf("owners = %v", owners)
	}
	if _, ok := owners["__init__.py"]; ok {
		t.Error("module files must not be treated as console scripts")
	}
}

func TestInstallArgs(t *testing.T) {
	cases := []struct {
		cmd  string
		want []string
	}{
		// The motivating case: gdb was typed but rpm recorded it as a dependency.
		{"dnf install gcc-c++ gdb cmake make ninja-build", []string{"gcc-c++", "gdb", "cmake", "make", "ninja-build"}},
		{"dnf install -y snapper dnf-plugin-snapper", []string{"snapper", "dnf-plugin-snapper"}},
		{"dnf install ./example-repo-release-1.0.3-1.noarch.rpm", nil}, // local file
		{"dnf install @virtualization", nil},                           // group
		{"dnf upgrade subfinder -y", nil},                              // not an install
		{"dnf remove -y pinta", nil},
	}
	for _, tc := range cases {
		got := installArgs(tc.cmd)
		if len(got) != len(tc.want) {
			t.Errorf("installArgs(%q) = %v, want %v", tc.cmd, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("installArgs(%q) = %v, want %v", tc.cmd, got, tc.want)
				break
			}
		}
	}
}

func TestItemIDStability(t *testing.T) {
	// ID is the catalog key: if this changes shape, every annotation orphans.
	if got := (Item{Source: "rpm", Key: "nmap"}).ID(); got != "rpm:nmap" {
		t.Errorf("ID() = %q, want %q", got, "rpm:nmap")
	}
}
