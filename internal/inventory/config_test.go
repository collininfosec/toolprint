package inventory

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestExpandAndPortableAreInverse(t *testing.T) {
	home := "/home/tester"
	cases := map[string]string{
		"~/go/bin":  filepath.Join(home, "go/bin"),
		"~":         home,
		"/opt/tool": "/opt/tool", // outside home: unchanged
	}
	for in, wantAbs := range cases {
		if got := expand(home, in); got != wantAbs {
			t.Errorf("expand(%q) = %q, want %q", in, got, wantAbs)
		}
		// portable(expand(x)) should return the original ~-form (or absolute).
		if got := portable(home, wantAbs); got != in {
			t.Errorf("portable(%q) = %q, want %q", wantAbs, got, in)
		}
	}
}

func TestParseModeDefaultsToExecutables(t *testing.T) {
	if parseMode("entries") != ModeEntries || parseMode("scripts") != ModeScripts {
		t.Error("named modes did not parse")
	}
	if parseMode("") != ModeExecutables || parseMode("nonsense") != ModeExecutables {
		t.Error("unknown mode should default to executables")
	}
}

func TestProbesFromConfigBuildsDeclaredSet(t *testing.T) {
	cfg := Config{
		Packages: PackageConfig{RPM: true, Flatpak: true},
		Dirs:     []DirConfig{{Name: "gobin", Path: "~/go/bin", Mode: "executables"}},
		Manual:   []string{"~/BurpSuitePro"},
	}
	probes := ProbesFromConfig("/home/tester", cfg)

	var sources []string
	for _, p := range probes {
		sources = append(sources, p.Source())
	}
	want := []string{"rpm", "flatpak", "gobin", "manual"}
	if !reflect.DeepEqual(sources, want) {
		t.Errorf("probe sources = %v, want %v", sources, want)
	}
	// An empty config builds no probes — detection is a separate, explicit step.
	if got := ProbesFromConfig("/home/tester", Config{}); len(got) != 0 {
		t.Errorf("empty config built %d probes, want 0", len(got))
	}
}

func TestConfigRoundTrips(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	orig := Config{
		Packages: PackageConfig{Dpkg: true, LocalBin: true},
		Dirs:     []DirConfig{{Name: "cargo", Path: "~/.cargo/bin", Mode: "executables"}},
		Usage:    UsageConfig{HistoryFiles: []string{"~/.bash_history"}, Atime: true, Stoplist: []string{"foo"}},
		Addr:     "127.0.0.1:9000",
	}
	if err := SaveConfig(path, orig); err != nil {
		t.Fatal(err)
	}
	got, fromDisk, err := LoadConfig(path, "/home/tester")
	if err != nil {
		t.Fatal(err)
	}
	if !fromDisk {
		t.Error("LoadConfig reported not-from-disk for a file that exists")
	}
	if !reflect.DeepEqual(got, orig) {
		t.Errorf("round trip changed the config:\n got %+v\nwant %+v", got, orig)
	}
}

func TestLoadConfigMissingFileFallsBackToDetect(t *testing.T) {
	home := t.TempDir()
	got, fromDisk, err := LoadConfig(filepath.Join(home, "absent.json"), home)
	if err != nil {
		t.Fatalf("a missing config must not be an error: %v", err)
	}
	if fromDisk {
		t.Error("fromDisk should be false when the file is absent")
	}
	// Detect always enables atime on Linux, so the fallback is non-empty.
	if !got.Usage.Atime {
		t.Error("expected detected defaults, got a zero config")
	}
}

// Detect must only enable directory probes for paths that actually exist, so a
// generated config never points at things that are not there.
func TestDetectOnlyIncludesExistingDirs(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "go", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := Detect(home)

	names := map[string]string{}
	for _, d := range cfg.Dirs {
		names[d.Name] = d.Path
	}
	if p, ok := names["gobin"]; !ok || p != "~/go/bin" {
		t.Errorf("gobin should be detected as ~/go/bin, got %q (ok=%v)", p, ok)
	}
	if _, ok := names["cargo"]; ok {
		t.Error("cargo dir does not exist but was included")
	}
}

func TestFirstCommandToken(t *testing.T) {
	cases := map[string]string{
		"naabu -host example.com":       "naabu",
		"  httpx -silent":               "httpx",
		"sudo nmap -sV target":          "nmap",      // leading sudo skipped
		"FOO=bar ffuf -w list":          "ffuf",      // env assignment skipped
		"/usr/bin/rg pattern":           "rg",        // path reduced to basename
		": 1700000000:0;subfinder -d x": "subfinder", // zsh extended history
		"":                              "",
		"   ":                           "",
	}
	for line, want := range cases {
		if got := firstCommandToken(line); got != want {
			t.Errorf("firstCommandToken(%q) = %q, want %q", line, got, want)
		}
	}
}

// A hand-written config using ~ must work: filepath.Glob and os.ReadFile take ~
// literally, so NewUsageScanner has to expand it or the signal silently dies.
func TestUsageConfigExpandsTilde(t *testing.T) {
	home := "/home/tester"
	s := NewUsageScanner(home, time.Time{}, UsageConfig{
		TranscriptGlobs: []string{"~/.claude/projects/*/*.jsonl"},
		HistoryFiles:    []string{"~/.bash_history"},
	})
	if got := s.TranscriptGlobs[0]; got != home+"/.claude/projects/*/*.jsonl" {
		t.Errorf("transcript glob not expanded: %q", got)
	}
	if got := s.HistoryFiles[0]; got != home+"/.bash_history" {
		t.Errorf("history path not expanded: %q", got)
	}
}

// History is the primary usage signal for anyone without a transcript corpus,
// so a tool typed in shell history must rank above one never used.
func TestHistoryDrivesRankingWithoutTranscripts(t *testing.T) {
	home := t.TempDir()
	hist := filepath.Join(home, ".bash_history")
	body := ""
	for i := 0; i < 20; i++ {
		body += "naabu -host x\n"
	}
	body += "ls\ncd ..\n" // noise that is not in the vocabulary
	if err := os.WriteFile(hist, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	u := UsageScanner{
		Home:         home,
		HistoryFiles: []string{hist},
	}.Scan(context.Background(), []Item{
		{Source: "gobin", Key: "naabu", Name: "naabu"},
		{Source: "gobin", Key: "amass", Name: "amass"},
	})

	if u["gobin:naabu"].Signals["invocations"] != 20 {
		t.Errorf("naabu invocations = %v, want 20", u["gobin:naabu"].Signals["invocations"])
	}
	if u["gobin:naabu"].Score <= u["gobin:amass"].Score {
		t.Errorf("a tool in history (%v) did not outrank an unused one (%v)",
			u["gobin:naabu"].Score, u["gobin:amass"].Score)
	}
}
