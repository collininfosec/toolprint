package inventory

import (
	"os"
	"path/filepath"
)

// Detect inspects the machine and returns a starter Config. It is what
// `toolprint init` writes, and what the server falls back to when no config file
// exists yet — so toolprint is useful before it is configured, and configuring
// it is a matter of editing what Detect guessed rather than writing from blank.
//
// Everything here is a heuristic on purpose: it enables a probe only when the
// evidence for it is present (the binary exists, the directory exists), so a
// generated config never references things that are not there. Tune the result;
// do not treat it as authoritative.
func Detect(home string) Config {
	c := Config{
		Packages: detectPackages(home),
		Usage:    detectUsage(home),
		Dirs:     detectDirs(home),
	}
	return c
}

// detectPackages turns on a probe only if its tool is on PATH. On a normal
// system exactly one of rpm/dpkg/pacman is present.
func detectPackages(home string) PackageConfig {
	return PackageConfig{
		RPM:      have("rpm"),
		Dpkg:     have("dpkg") && have("apt-mark"),
		Pacman:   have("pacman"),
		Flatpak:  have("flatpak"),
		Pip:      have("python3") || have("pip"),
		NPM:      have("npm"),
		LocalBin: exists(filepath.Join(home, ".local", "bin")),
	}
}

// dirCandidate is a well-known tool directory and how to read it.
type dirCandidate struct {
	name string
	rel  string // relative to home, or absolute if it starts with /
	mode string
}

// dirCandidates are the usual places tools accumulate across ecosystems. Only
// the ones that actually exist end up in the config, so this list can be broad.
var dirCandidates = []dirCandidate{
	{"gobin", "go/bin", "executables"},     // go install
	{"cargo", ".cargo/bin", "executables"}, // rust
	{"userbin", "bin", "executables"},      // ~/bin, the classic
	{"npmglobal", ".npm-global/bin", "executables"},
	{"pipx", ".local/pipx/venvs", "entries"},
	{"opt", "/opt", "entries"},            // vendor installs
	{"tools", "tools", "entries"},         // a manual "clone it here" dir
	{"scripts", "bin/scripts", "scripts"}, // personal scripts
}

func detectDirs(home string) []DirConfig {
	var out []DirConfig
	for _, d := range dirCandidates {
		path := d.rel
		if len(path) == 0 || path[0] != '/' {
			path = filepath.Join(home, d.rel)
		}
		if !exists(path) {
			continue
		}
		out = append(out, DirConfig{Name: d.name, Path: portable(home, path), Mode: d.mode})
	}
	return out
}

// detectUsage enables each signal only when its source is present, and picks a
// primary automatically: Claude Code transcripts if the tree exists, otherwise
// shell history does the heavy lifting.
func detectUsage(home string) UsageConfig {
	u := UsageConfig{Atime: true}

	if exists(filepath.Join(home, ".claude", "projects")) {
		u.TranscriptGlobs = []string{
			filepath.Join(home, ".claude", "projects", "*", "*.jsonl"),
		}
	}
	for _, h := range []string{".bash_history", ".zsh_history", ".local/share/fish/fish_history"} {
		p := filepath.Join(home, h)
		if exists(p) {
			u.HistoryFiles = append(u.HistoryFiles, p)
		}
	}
	u.Gnome = exists(filepath.Join(home, ".local", "share", "gnome-shell", "application_state"))
	return u
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// portable rewrites a path under home into its ~-form so a generated config
// reads cleanly and does not hardcode a username. Paths outside home (e.g.
// /opt) are left absolute. It is the inverse of expand().
func portable(home, path string) string {
	rel, err := filepath.Rel(home, path)
	if err != nil || rel == ".." || len(rel) >= 3 && rel[:3] == ".."+string(filepath.Separator) {
		return path
	}
	if rel == "." {
		return "~"
	}
	return "~/" + rel
}
