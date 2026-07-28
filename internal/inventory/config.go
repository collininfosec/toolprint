package inventory

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

// Config declares what toolprint enumerates and what it treats as usage evidence.
//
// This is the file you edit to fit toolprint to your machine. `toolprint init`
// writes a starter version by inspecting the system (see detect.go); everything
// in it is meant to be hand-tuned afterwards. Nothing here is secret — it is a
// description of where your tools live, not a copy of them.
//
// A zero Config is still valid: with no file present the server falls back to
// Detect(), so toolprint does something sensible before you have configured
// anything. The point of writing the file is to override that.
type Config struct {
	// Dirs are directories to enumerate. Each becomes a DirProbe. This is where
	// most of your customisation goes — every language toolchain and every
	// "drop a binary here" location is just a directory.
	Dirs []DirConfig `json:"dirs"`

	// Manual are individual paths no package manager knows about: vendor
	// tarballs, AppImages, SDK trees, a GUI app under /opt. Files or directories.
	Manual []string `json:"manual"`

	// Packages toggles the system package-manager probes. `init` sets these from
	// what it finds; only one of rpm/dpkg/pacman is normally true.
	Packages PackageConfig `json:"packages"`

	// Usage configures the "most used" ranking. Turn off what does not apply.
	Usage UsageConfig `json:"usage"`

	// Addr is the loopback listen address for `toolprint serve`.
	Addr string `json:"addr,omitempty"`
}

// DirConfig is one directory probe. Mode is "executables", "entries" or
// "scripts" (see DirMode); an unknown or empty Mode defaults to executables.
type DirConfig struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Mode string `json:"mode"`
}

// PackageConfig enables system package probes. LocalBin (~/.local/bin with pip
// console-script attribution) is separate because it is not distro-specific.
type PackageConfig struct {
	RPM      bool `json:"rpm"`
	Dpkg     bool `json:"dpkg"`
	Pacman   bool `json:"pacman"`
	Flatpak  bool `json:"flatpak"`
	Pip      bool `json:"pip"`
	NPM      bool `json:"npm"`
	LocalBin bool `json:"localbin"`
}

// UsageConfig selects usage signals. Each is independent; the ranking blends
// whatever is enabled and shows its work per item.
type UsageConfig struct {
	// TranscriptGlobs point at machine-readable records of what actually ran —
	// by default Claude Code transcripts. This is the strongest signal *if you
	// have it*. Most people do not; leave it empty and history carries the rank.
	TranscriptGlobs []string `json:"transcript_globs"`

	// HistoryFiles are shell history files. The first token of each line is
	// counted as an invocation. Honest caveat: shell history is usually capped
	// (HISTFILESIZE) and timestamp-less, so it is a floor, not a ceiling — but
	// for anyone who drives tools by typing them, it is the primary signal.
	HistoryFiles []string `json:"history_files"`

	// Gnome reads GNOME Shell's own (already decayed) app-usage tracker. GUI
	// apps only, and GNOME only.
	Gnome bool `json:"gnome"`

	// Atime uses last-access time as a capped recency signal. Cheap, covers
	// everything, but on most modern mounts (relatime) it resolves to ~a day.
	Atime bool `json:"atime"`

	// Stoplist adds names to the built-in list of words that are also ordinary
	// English/source tokens. A stoplisted name is ranked on invocations only, so
	// it stops scoring for incidental prose mentions. Add your own noise here.
	Stoplist []string `json:"stoplist"`
}

// ConfigPath is where the config lives. Honours XDG_CONFIG_HOME.
func ConfigPath() string {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "toolprint", "config.json")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "toolprint", "config.json")
}

// LoadConfig reads the config. A missing file returns (Detect(home), false) —
// the detected defaults, flagged as not-from-disk so callers can hint the user
// to run `init`. A present-but-broken file is a real error worth surfacing.
func LoadConfig(path, home string) (Config, bool, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return Detect(home), false, nil
	}
	if err != nil {
		return Config{}, false, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, false, err
	}
	return c, true, nil
}

// SaveConfig writes the config to path, creating parent directories.
func SaveConfig(path string, c Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return WriteConfigTo(f, c)
}

// WriteConfigTo renders the config with an explanatory header. JSON has no
// comments, so the guidance rides in a leading "_readme" key that the loader
// ignores (unknown fields are dropped by encoding/json).
func WriteConfigTo(w io.Writer, c Config) error {
	wrapped := map[string]any{
		"_readme": "toolprint config — edit freely. Regenerate a fresh detected " +
			"version any time with `toolprint init -print`. Docs: docs/ADAPTING.md.",
		"dirs":     c.Dirs,
		"manual":   c.Manual,
		"packages": c.Packages,
		"usage":    c.Usage,
	}
	if c.Addr != "" {
		wrapped["addr"] = c.Addr
	}
	data, err := json.MarshalIndent(wrapped, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(data, '\n'))
	return err
}

// ProbesFromConfig builds the probe set a Config describes. Order is stable so
// snapshots diff cleanly. An empty Config yields an empty probe set — call
// Detect first if you want sensible defaults.
func ProbesFromConfig(home string, c Config) []Probe {
	var probes []Probe

	if c.Packages.RPM {
		probes = append(probes, RPMProbe{})
	}
	if c.Packages.Dpkg {
		probes = append(probes, DpkgProbe{})
	}
	if c.Packages.Pacman {
		probes = append(probes, PacmanProbe{})
	}
	if c.Packages.Flatpak {
		probes = append(probes, FlatpakProbe{})
	}
	if c.Packages.Pip {
		probes = append(probes, PipProbe{Home: home})
	}
	if c.Packages.NPM {
		probes = append(probes, NPMProbe{})
	}
	if c.Packages.LocalBin {
		probes = append(probes, LocalBinProbe{Home: home})
	}

	for _, d := range c.Dirs {
		probes = append(probes, DirProbe{Name: d.Name, Root: expand(home, d.Path), Mode: parseMode(d.Mode)})
	}
	if len(c.Manual) > 0 {
		paths := make([]string, len(c.Manual))
		for i, p := range c.Manual {
			paths[i] = expand(home, p)
		}
		probes = append(probes, ManualProbe{Paths: paths})
	}
	return probes
}

// parseMode maps a config string to a DirMode, defaulting to executables.
func parseMode(s string) DirMode {
	switch s {
	case "entries":
		return ModeEntries
	case "scripts":
		return ModeScripts
	default:
		return ModeExecutables
	}
}

// expand resolves a leading ~ or ~/ against home so configs stay portable.
func expand(home, p string) string {
	if p == "~" {
		return home
	}
	if len(p) >= 2 && p[0] == '~' && (p[1] == '/' || p[1] == filepath.Separator) {
		return filepath.Join(home, p[2:])
	}
	return p
}
