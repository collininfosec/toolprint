package inventory

import (
	"context"
	"os"
	"strings"
)

// FlatpakProbe enumerates installed flatpak applications. Runtimes are excluded
// (--app): they are dependencies, not tools the user chose.
//
// This is the install method v1 missed entirely, which is how OWASP ZAP stayed
// invisible despite being a major security tool.
type FlatpakProbe struct{}

func (FlatpakProbe) Source() string { return "flatpak" }

func (FlatpakProbe) Enumerate(ctx context.Context) ([]Item, error) {
	if !have("flatpak") {
		return nil, nil
	}
	out, err := run(ctx, "flatpak", "list", "--app", "--columns=application,name,version")
	if err != nil {
		return nil, err
	}
	items := []Item{}
	for _, l := range lines(out) {
		f := strings.Split(l, "\t")
		if len(f) == 0 || f[0] == "" {
			continue
		}
		it := Item{
			Source:     "flatpak",
			Key:        f[0], // reverse-DNS app id: the stable identity
			Name:       f[0],
			Provenance: ProvDirect, // installing a flatpak app is always deliberate
		}
		if len(f) > 1 && f[1] != "" {
			it.Name = f[1]
		}
		if len(f) > 2 {
			it.Version = f[2]
		}
		items = append(items, it)
	}
	return items, nil
}

// PipProbe enumerates top-level user pip packages.
//
// --not-required is what makes this useful: it drops packages that exist only
// because something else needs them, collapsing 56 installed packages to the 6
// that were actually requested.
type PipProbe struct {
	Home string
}

func (PipProbe) Source() string { return "pip" }

func (p PipProbe) Enumerate(ctx context.Context) ([]Item, error) {
	if !have("python3") {
		return nil, nil
	}
	home := p.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	// Console scripts are how a pip package is actually invoked: nobody types
	// "frida-tools", they type frida-ps. LocalBinProbe already reads these
	// RECORDs to attribute the scripts; here the same data runs the other way so
	// the package can be credited for its own commands' usage.
	scripts := map[string][]string{}
	for script, dist := range consoleScriptOwners(home) {
		k := pipKey(dist)
		scripts[k] = append(scripts[k], script)
	}

	out, err := run(ctx, "python3", "-m", "pip", "list", "--user", "--not-required",
		"--format=freeze", "--disable-pip-version-check")
	if err != nil {
		return nil, err
	}
	items := []Item{}
	for _, l := range lines(out) {
		name, version, _ := strings.Cut(l, "==")
		name = strings.TrimSpace(name)
		if name == "" || strings.HasPrefix(name, "-") {
			continue
		}
		key := strings.ToLower(name)
		items = append(items, Item{
			Source:     "pip",
			Key:        key,
			Name:       name,
			Version:    strings.TrimSpace(version),
			Provenance: ProvDirect,
			Commands:   scripts[pipKey(key)],
		})
	}
	return items, nil
}

// pipKey normalises a distribution name for matching. pip reports "frida-tools"
// while the dist-info directory is written "frida_tools"; PEP 503 says the two
// are the same project.
func pipKey(s string) string {
	return strings.NewReplacer("-", "_", ".", "_").Replace(strings.ToLower(s))
}

// NPMProbe enumerates globally-installed npm packages.
type NPMProbe struct{}

func (NPMProbe) Source() string { return "npm" }

func (NPMProbe) Enumerate(ctx context.Context) ([]Item, error) {
	if !have("npm") {
		return nil, nil
	}
	// --parseable prints one install path per line; the last path segment(s)
	// carry the package name. This avoids depending on npm's tree-drawing glyphs,
	// which differ across npm versions.
	out, err := run(ctx, "npm", "ls", "-g", "--depth=0", "--parseable")
	if err != nil {
		return nil, err
	}
	items := []Item{}
	for i, l := range lines(out) {
		if i == 0 {
			continue // the global prefix itself, not a package
		}
		idx := strings.Index(l, "node_modules/")
		if idx < 0 {
			continue
		}
		name := l[idx+len("node_modules/"):]
		if name == "" {
			continue
		}
		it := Item{
			Source:     "npm",
			Key:        name,
			Name:       name,
			Path:       l,
			Provenance: ProvDirect,
		}
		// A scoped package is never typed in full: @supabase/cli is invoked as
		// `supabase`. The scope is the closest thing to the command name that the
		// install path can tell us, and it beats the alternative — the trailing
		// segment, which is usually the word "cli".
		if scope, rest, ok := strings.Cut(strings.TrimPrefix(name, "@"), "/"); ok && rest != "" {
			it.Commands = []string{scope}
		}
		items = append(items, it)
	}
	return items, nil
}
