package inventory

import (
	"context"
	"strings"
)

// PacmanProbe enumerates explicitly-installed packages on Arch.
//
// `pacman -Qe` lists packages installed explicitly rather than as dependencies —
// the same intent distinction apt-mark and the RPM leaf-filter draw, but pacman
// records it natively, so this probe is the simplest of the three.
//
// NOTE: same-shape-as-RPMProbe, only exercised on Fedora so far. If you run
// Arch, sanity-check this first; corrections welcome.
type PacmanProbe struct{}

func (PacmanProbe) Source() string { return "pacman" }

func (p PacmanProbe) Enumerate(ctx context.Context) ([]Item, error) {
	if !have("pacman") {
		return nil, nil
	}
	// -Q is a local query and does not hit the network. "name version" per line.
	out, err := run(ctx, "pacman", "-Qe")
	if err != nil {
		return nil, err
	}
	var names []string
	versions := map[string]string{}
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		names = append(names, f[0])
		if len(f) > 1 {
			versions[f[0]] = f[1]
		}
	}
	if len(names) == 0 {
		return nil, nil
	}

	cmds := pacmanCommands(ctx, names)
	items := make([]Item, 0, len(names))
	for _, name := range names {
		items = append(items, Item{
			Source:     "pacman",
			Key:        name,
			Name:       name,
			Version:    versions[name],
			Provenance: ProvFlagged, // explicitly installed, but no command line witnessed
			Commands:   cmds[name],
		})
	}
	return items, nil
}

// pacmanCommands maps package -> command names via `pacman -Ql`, which prints
// "pkg /path" lines and so, unlike dpkg, can be read in a single call.
func pacmanCommands(ctx context.Context, names []string) map[string][]string {
	out, err := run(ctx, "pacman", append([]string{"-Ql"}, names...)...)
	if err != nil && out == "" {
		return nil
	}
	cmds := map[string][]string{}
	for _, l := range lines(out) {
		pkg, path, ok := strings.Cut(l, " ")
		if !ok {
			continue
		}
		for _, d := range binDirs {
			if rest, ok := strings.CutPrefix(path, d); ok && rest != "" && !strings.Contains(rest, "/") {
				if rest != pkg {
					cmds[pkg] = append(cmds[pkg], rest)
				}
				break
			}
		}
	}
	return cmds
}
