package inventory

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DirMode selects what a DirProbe considers an item.
type DirMode int

const (
	// ModeExecutables: only executable regular files (e.g. ~/go/bin).
	ModeExecutables DirMode = iota
	// ModeEntries: every top-level entry, dirs included (e.g. ~/tools, where a
	// "tool" is usually a cloned directory rather than a single binary).
	ModeEntries
	// ModeScripts: executables plus recognised script extensions, skipping the
	// build detritus that accumulates alongside first-party scripts.
	ModeScripts
)

// DirProbe enumerates a directory. Most install methods are really "a directory
// someone drops things into", so one configurable probe covers cases like
// ~/go/bin, ~/.cargo/bin, ~/tools and a personal scripts folder.
type DirProbe struct {
	Name string // source name
	Root string // absolute path
	Mode DirMode
}

func (d DirProbe) Source() string { return d.Name }

// scriptExts are extensions we treat as scripts even without the +x bit, since a
// script invoked as `python foo.py` is still a tool worth cataloguing.
var scriptExts = map[string]bool{".sh": true, ".py": true, ".pl": true, ".rb": true}

// skipNames never represent a tool.
var skipNames = map[string]bool{"__pycache__": true, ".git": true, "node_modules": true}

func (d DirProbe) Enumerate(ctx context.Context) ([]Item, error) {
	entries, err := os.ReadDir(d.Root)
	if os.IsNotExist(err) {
		return nil, nil // a root this machine doesn't use is not a failure
	}
	if err != nil {
		return nil, err
	}
	items := []Item{}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || skipNames[name] {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if !d.accepts(name, info) {
			continue
		}
		items = append(items, Item{
			Source:      d.Name,
			Key:         name,
			Name:        name,
			Path:        filepath.Join(d.Root, name),
			InstalledAt: info.ModTime().Format("2006-01-02"),
			Provenance:  ProvPresent,
		})
	}
	return items, nil
}

func (d DirProbe) accepts(name string, info fs.FileInfo) bool {
	switch d.Mode {
	case ModeEntries:
		return true
	case ModeExecutables:
		return info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
	case ModeScripts:
		if !info.Mode().IsRegular() {
			return false
		}
		if info.Mode().Perm()&0o111 != 0 {
			return true
		}
		return scriptExts[strings.ToLower(filepath.Ext(name))]
	}
	return false
}

// LocalBinProbe enumerates ~/.local/bin, attributing console scripts to the pip
// package that installed them.
//
// On a busy machine most entries here are console scripts, and a single package
// can contribute many of them. Listing each one as a tool is noise, because the
// package is the tool. Attribution folds them away and leaves the genuine
// standalone binaries, which are the ones a human should actually describe.
type LocalBinProbe struct {
	Home string
}

func (LocalBinProbe) Source() string { return "localbin" }

func (p LocalBinProbe) Enumerate(ctx context.Context) ([]Item, error) {
	home := p.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	owners := consoleScriptOwners(home)

	dir := filepath.Join(home, ".local", "bin")
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	items := []Item{}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		it := Item{
			Source:      "localbin",
			Key:         name,
			Name:        name,
			Path:        filepath.Join(dir, name),
			InstalledAt: info.ModTime().Format("2006-01-02"),
			Provenance:  ProvPresent,
		}
		// Owner is what lets the UI fold these away without losing them.
		if owner, ok := owners[name]; ok {
			it.Owner = owner
			it.Origin = "console script of " + owner
		}
		items = append(items, it)
	}
	return items, nil
}

// consoleScriptOwners maps a script name in ~/.local/bin to the pip distribution
// that installed it, by reading each dist-info RECORD.
func consoleScriptOwners(home string) map[string]string {
	owners := map[string]string{}
	pattern := filepath.Join(home, ".local", "lib", "python*", "site-packages", "*.dist-info", "RECORD")
	records, _ := filepath.Glob(pattern)
	for _, rec := range records {
		dist := filepath.Base(filepath.Dir(rec))      // "frida_tools-14.10.4.dist-info"
		dist = strings.TrimSuffix(dist, ".dist-info") //  frida_tools-14.10.4
		if i := strings.LastIndex(dist, "-"); i > 0 { //  frida_tools
			dist = dist[:i]
		}
		data, err := os.ReadFile(rec)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			path, _, _ := strings.Cut(line, ",")
			// RECORD paths are relative to site-packages, so scripts appear as
			// "../../../bin/frida-ps".
			if !strings.Contains(path, "/bin/") {
				continue
			}
			if base := filepath.Base(path); base != "" {
				owners[base] = dist
			}
		}
	}
	return owners
}

// ManualProbe reports specific paths that no package manager knows about, such as
// vendor tarballs, AppImages, and SDK trees. A large hand-installed app like Burp
// Suite Pro under the home directory is the motivating case: it can be a big and
// important tool that no package probe will ever see, because nothing enumerates
// an arbitrary path unless you name it.
type ManualProbe struct {
	Paths []string // absolute paths; may be files or directories
}

func (ManualProbe) Source() string { return "manual" }

func (p ManualProbe) Enumerate(ctx context.Context) ([]Item, error) {
	items := []Item{}
	for _, path := range p.Paths {
		info, err := os.Stat(path)
		if err != nil {
			continue // configured but absent: simply not installed
		}
		items = append(items, Item{
			Source:      "manual",
			Key:         filepath.Base(path),
			Name:        filepath.Base(path),
			Path:        path,
			InstalledAt: info.ModTime().Format("2006-01-02"),
			Provenance:  ProvDirect, // it is here because a human put it here
		})
	}
	return items, nil
}

// DefaultProbes is the probe set for a machine with no config file: whatever
// Detect can infer from what is installed and which directories exist. Once a
// config exists, ProbesFromConfig drives the set instead — this is only the
// zero-configuration fallback so toolprint does something useful on first run.
func DefaultProbes(home string) []Probe {
	return ProbesFromConfig(home, Detect(home))
}

// Now is indirected so tests can stamp a deterministic collection time.
var Now = time.Now
