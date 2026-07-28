package inventory

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// mkCorpus writes a fake transcript tree and returns its root. One file per
// entry, named like the real thing so the glob matches.
func mkCorpus(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		dir := filepath.Join(root, "proj")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name+".jsonl"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func scanFor(t *testing.T, items []Item, corpus string, files map[string]string) map[string]Usage {
	t.Helper()
	root := corpus
	if root == "" {
		root = mkCorpus(t, files)
	}
	return UsageScanner{
		Home:            t.TempDir(),
		Now:             time.Now(),
		TranscriptGlobs: []string{filepath.Join(root, "*", "*.jsonl")},
		Atime:           true,
	}.Scan(context.Background(), items)
}

func TestScanCountsMentionsAndInvocations(t *testing.T) {
	items := []Item{{Source: "gobin", Key: "naabu", Name: "naabu"}}
	u := scanFor(t, items, "", map[string]string{
		"a": `{"tool":"Bash","input":{"command":"naabu -list hosts.txt | httpx"}}` + "\n" +
			`{"text":"we should probably run naabu again on that scope"}` + "\n",
	})

	got := u["gobin:naabu"]
	if got.Signals["mentions"] != 2 {
		t.Errorf("mentions = %v, want 2", got.Signals["mentions"])
	}
	if got.Signals["invocations"] != 1 {
		t.Errorf("invocations = %v, want 1", got.Signals["invocations"])
	}
	if got.Score <= 0 {
		t.Errorf("score = %v, want > 0", got.Score)
	}
}

// A name at a command head after a pipe or && is an invocation; the same name
// inside a file being edited is not. This is the distinction that separates
// "ran nuclei" from "the word nuclei appears in some Go source".
func TestInvocationsOnlyCountInsideCommandStrings(t *testing.T) {
	items := []Item{
		{Source: "gobin", Key: "httpx", Name: "httpx"},
		{Source: "gobin", Key: "katana", Name: "katana"},
	}
	u := scanFor(t, items, "", map[string]string{
		"a": `{"input":{"command":"cat urls | httpx -silent && katana -jc"}}` + "\n" +
			`{"input":{"content":"re := regexp.MustCompile(\"httpx|katana\")"}}` + "\n",
	})

	for _, name := range []string{"gobin:httpx", "gobin:katana"} {
		if got := u[name].Signals["invocations"]; got != 1 {
			t.Errorf("%s invocations = %v, want 1 (the pipeline only)", name, got)
		}
		if got := u[name].Signals["mentions"]; got != 2 {
			t.Errorf("%s mentions = %v, want 2", name, got)
		}
	}
}

// The trap that made VS Code out-rank every recon tool on the first real run:
// "code" appeared ~12,000 times as an English word and inside source being
// edited. A stoplisted name must be ranked on its invocations alone.
func TestStoplistedNameRanksOnInvocationsNotProse(t *testing.T) {
	prose := ""
	for i := 0; i < 500; i++ {
		prose += `{"text":"look at the code in that file, the code is fine"}` + "\n"
	}
	items := []Item{
		{Source: "rpm", Key: "code", Name: "code"},
		{Source: "gobin", Key: "naabu", Name: "naabu"},
	}
	u := scanFor(t, items, "", map[string]string{
		"a": prose + `{"input":{"command":"naabu -host example.com"}}` + "\n" +
			`{"text":"naabu naabu naabu"}` + "\n",
	})

	if m := u["rpm:code"].Signals["mentions"]; m < 1000 {
		t.Fatalf("fixture is wrong: code mentions = %v, want >= 1000", m)
	}
	if u["rpm:code"].Score >= u["gobin:naabu"].Score {
		t.Errorf("code (%v) outranked naabu (%v) on prose alone",
			u["rpm:code"].Score, u["gobin:naabu"].Score)
	}
}

// A quoted string that is exactly a name is a label, not a command. Real shell
// begins after "command":" and keeps going.
func TestCommandSpansHandleEscapesAndStopAtEnd(t *testing.T) {
	buf := []byte(`{"command":"grep -r \"needle\" ." ,"other":"naabu"}`)
	spans := commandSpans(buf)
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1: %q", len(spans), spans)
	}
	if want := `grep -r \"needle\" .`; string(spans[0]) != want {
		t.Errorf("span = %q, want %q", spans[0], want)
	}
}

// The npm trap: @supabase/cli's install *directory* basename is "cli", a token
// that occurred 46,690 times in the corpus and put it at rank 1. A directory
// basename is not a command, so the vocabulary must not learn it.
func TestDirectoryBasenameIsNotVocabulary(t *testing.T) {
	dir := t.TempDir()
	pkg := filepath.Join(dir, "cli")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "rg")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	v := vocabulary([]Item{
		{Source: "npm", Key: "@supabase/cli", Name: "@supabase/cli", Path: pkg},
		{Source: "rpm", Key: "ripgrep", Name: "ripgrep", Path: bin},
	})
	if _, ok := v["cli"]; ok {
		t.Error("vocabulary learned a directory basename")
	}
	if _, ok := v["ripgrep"]; !ok {
		t.Error("vocabulary lost the package name")
	}
}

// Commands is what lets a package be found under the name it is typed by.
func TestVocabularyIncludesCommands(t *testing.T) {
	v := vocabulary([]Item{
		{Source: "rpm", Key: "bind-utils", Name: "bind-utils", Commands: []string{"dig", "nslookup"}},
	})
	for _, want := range []string{"bind-utils", "dig", "nslookup"} {
		ids, ok := v[want]
		if !ok {
			t.Fatalf("vocabulary missing %q", want)
		}
		if len(ids) != 1 || ids[0] != "rpm:bind-utils" {
			t.Errorf("%q credits %v, want [rpm:bind-utils]", want, ids)
		}
	}
}

func TestUsableTokenRejectsNoise(t *testing.T) {
	for _, bad := range []string{"rg", "", "12345", "a", "  "} {
		if usableToken(bad) {
			t.Errorf("usableToken(%q) = true, want false", bad)
		}
	}
	for _, good := range []string{"ripgrep", "backup-db.sh", "bind-utils", "python3"} {
		if !usableToken(good) {
			t.Errorf("usableToken(%q) = false, want true", good)
		}
	}
}

// GNOME scores are normalised against every app it tracks. Measuring against the
// matched subset alone handed a perfect 100 to whichever GUI app happened to be
// enumerated, regardless of how little it was used.
func TestGnomeNormalisesAgainstAllTrackedApps(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "application_state")
	if err := os.WriteFile(state, []byte(`<?xml version="1.0"?>
<application-state>
  <context id="">
    <application id="org.gnome.Ptyxis.desktop" score="13049.0" last-seen="1785209157"/>
    <application id="md.obsidian.Obsidian.desktop" score="2978.9" last-seen="1785199269"/>
  </context>
</application-state>`), 0o644); err != nil {
		t.Fatal(err)
	}

	u := UsageScanner{
		Home:       dir,
		Now:        time.Unix(1785209157, 0),
		GnomeState: state,
	}.Scan(context.Background(), []Item{
		{Source: "flatpak", Key: "md.obsidian.Obsidian", Name: "Obsidian"},
	})

	got := u["flatpak:md.obsidian.Obsidian"]
	if got.Signals["gnome"] == 0 {
		t.Fatal("obsidian got no gnome signal")
	}
	if got.Score >= 100 {
		t.Errorf("score = %v; the terminal is used 4x more, so this must not be 100", got.Score)
	}
	if got.Score <= 0 {
		t.Errorf("score = %v, want > 0", got.Score)
	}
}

func TestGnomeCandidatesReduceDesktopIDs(t *testing.T) {
	cases := map[string]string{
		"org.mozilla.firefox":           "firefox", // reverse-DNS: last segment
		"spotify_spotify":               "spotify", // underscore split
		"com.github.PintaProject.Pinta": "pinta",   // last segment, lowercased
	}
	for did, want := range cases {
		found := false
		for _, c := range gnomeCandidates(did) {
			if c == want {
				found = true
			}
		}
		if !found {
			t.Errorf("gnomeCandidates(%q) = %v, missing %q", did, gnomeCandidates(did), want)
		}
	}
}

// A missing corpus and a missing state file are the normal case on a fresh
// machine. Usage is an enhancement to the inventory, never a precondition.
func TestUsageDegradesWhenSignalsAreAbsent(t *testing.T) {
	dir := t.TempDir()
	items := []Item{{Source: "gobin", Key: "naabu", Name: "naabu"}}
	u := UsageScanner{
		Home:            dir,
		Now:             time.Now(),
		TranscriptGlobs: []string{filepath.Join(dir, "nope", "*", "*.jsonl")},
		Atime:           true,
	}.Scan(context.Background(), items)

	if len(u) != 1 {
		t.Fatalf("got %d usages, want 1", len(u))
	}
	if u["gobin:naabu"].Score != 0 {
		t.Errorf("score = %v, want 0 with no evidence", u["gobin:naabu"].Score)
	}
}

// Older sessions must not outrank recent ones on raw volume alone.
func TestOlderSessionsDecay(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "proj")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, tok string, age time.Duration) {
		p := filepath.Join(dir, name+".jsonl")
		body := ""
		for i := 0; i < 200; i++ {
			body += `{"input":{"command":"` + tok + ` --scan"}}` + "\n"
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		when := time.Now().Add(-age)
		if err := os.Chtimes(p, when, when); err != nil {
			t.Fatal(err)
		}
	}
	write("old", "amass", 300*24*time.Hour)
	write("new", "katana", 1*time.Hour)

	u := UsageScanner{
		Home:            t.TempDir(),
		Now:             time.Now(),
		TranscriptGlobs: []string{filepath.Join(root, "*", "*.jsonl")},
		Atime:           true,
	}.Scan(context.Background(), []Item{
		{Source: "gobin", Key: "amass", Name: "amass"},
		{Source: "gobin", Key: "katana", Name: "katana"},
	})

	if u["gobin:amass"].Score >= u["gobin:katana"].Score {
		t.Errorf("a 300-day-old session (%v) did not decay below a fresh one (%v)",
			u["gobin:amass"].Score, u["gobin:katana"].Score)
	}
}

func TestApplyUsageAttachesByID(t *testing.T) {
	entries := Join([]Item{
		{Source: "gobin", Key: "naabu", Name: "naabu"},
		{Source: "gobin", Key: "gau", Name: "gau"},
	}, mkCatalog(t, nil))

	ApplyUsage(entries, map[string]Usage{"gobin:naabu": {Score: 91.5}})

	m := byID(entries)
	if m["gobin:naabu"].Usage.Score != 91.5 {
		t.Errorf("naabu usage = %v, want 91.5", m["gobin:naabu"].Usage.Score)
	}
	if m["gobin:gau"].Usage.Score != 0 {
		t.Errorf("gau usage = %v, want 0", m["gobin:gau"].Usage.Score)
	}
}

// Favorite is authored, so a favorite-only annotation is real data and must
// survive a save/load cycle rather than being pruned as an empty record.
func TestFavoriteOnlyAnnotationPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cat.json")
	c := NewCatalog(path)
	if err := c.Load(); err != nil {
		t.Fatal(err)
	}
	c.Set("gobin:naabu", Annotation{Favorite: true})
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}

	again := NewCatalog(path)
	if err := again.Load(); err != nil {
		t.Fatal(err)
	}
	a, ok := again.Get("gobin:naabu")
	if !ok || !a.Favorite {
		t.Errorf("favorite lost: got %+v ok=%v", a, ok)
	}
}

// A probe must never write the catalog, and a collection must never be able to
// erase authored prose. Usage lands in the snapshot only.
func TestUsageDoesNotTouchTheCatalog(t *testing.T) {
	cat := mkCatalog(t, map[string]Annotation{
		"gobin:naabu": {Purpose: "port scanner"},
	})
	entries := Join([]Item{{Source: "gobin", Key: "naabu", Name: "naabu"}}, cat)
	ApplyUsage(entries, map[string]Usage{"gobin:naabu": {Score: 99}})

	if cat.Len() != 1 {
		t.Fatalf("catalog size = %d, want 1", cat.Len())
	}
	a, _ := cat.Get("gobin:naabu")
	if a.Purpose != "port scanner" {
		t.Errorf("purpose = %q, want unchanged", a.Purpose)
	}
	if a.Favorite {
		t.Error("a computed score wrote an authored field")
	}
}
