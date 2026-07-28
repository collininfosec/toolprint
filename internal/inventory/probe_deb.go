package inventory

import (
	"context"
	"strings"
)

// DpkgProbe enumerates deliberately-installed packages on Debian/Ubuntu.
//
// `apt-mark showmanual` is the intent signal: it lists packages a human (or the
// installer) explicitly asked for, as opposed to those pulled in as
// dependencies. That is the Debian-world equivalent of the RPM probe's job, and
// it needs no baseline subtraction because apt already tracks the manual/auto
// distinction for us.
//
// NOTE: written to the same shape as RPMProbe but only exercised on Fedora so
// far. If you run Debian/Ubuntu, this is the probe to check first; corrections
// welcome.
type DpkgProbe struct{}

func (DpkgProbe) Source() string { return "dpkg" }

func (p DpkgProbe) Enumerate(ctx context.Context) ([]Item, error) {
	if !have("apt-mark") {
		return nil, nil
	}
	out, err := run(ctx, "apt-mark", "showmanual")
	if err != nil {
		return nil, err
	}
	names := lines(out)
	if len(names) == 0 {
		return nil, nil
	}

	versions := dpkgVersions(ctx, names)
	cmds := dpkgCommands(ctx, names)

	items := make([]Item, 0, len(names))
	for _, name := range names {
		items = append(items, Item{
			Source:     "dpkg",
			Key:        name,
			Name:       name,
			Version:    versions[name],
			Provenance: ProvFlagged, // apt knows it is manual; no command line witnessed it
			Commands:   cmds[name],
		})
	}
	return items, nil
}

// dpkgVersions maps package -> installed version in one query.
func dpkgVersions(ctx context.Context, names []string) map[string]string {
	out, err := run(ctx, "dpkg-query", append([]string{"-f", "${Package}\t${Version}\n", "-W"}, names...)...)
	if err != nil && out == "" {
		return nil
	}
	m := map[string]string{}
	for _, l := range lines(out) {
		if name, ver, ok := strings.Cut(l, "\t"); ok {
			m[name] = ver
		}
	}
	return m
}

// dpkgCommands maps package -> the command names it installs, so usage ranking
// can find a tool under the name it is typed by (ripgrep ships `rg`).
func dpkgCommands(ctx context.Context, names []string) map[string][]string {
	// dpkg-query -L does not label its output by package when given several, so
	// this queries one at a time. Bounded by probeTimeout; if you have a very
	// large manual set and the probe times out, this is the first thing to cap.
	cmds := map[string][]string{}
	for _, name := range names {
		select {
		case <-ctx.Done():
			return cmds
		default:
		}
		l, err := run(ctx, "dpkg-query", "-L", name)
		if err != nil {
			continue
		}
		for _, path := range lines(l) {
			for _, d := range binDirs {
				if rest, ok := strings.CutPrefix(path, d); ok && rest != "" && !strings.Contains(rest, "/") {
					if rest != name {
						cmds[name] = append(cmds[name], rest)
					}
					break
				}
			}
		}
	}
	return cmds
}
