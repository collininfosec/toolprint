package inventory

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// RPMProbe enumerates deliberately-installed RPM packages.
//
// Neither available signal works alone (see docs/inventory-spec.md §4.1):
//
//	dnf history          — precise, dated, gives the exact command, but incomplete:
//	                       ripgrep and xclip have no history entry at all.
//	--userinstalled      — complete, but returns ~700 because Fedora flags the
//	                       entire base install as user-installed.
//
// So: take both, and subtract a baseline derived from the machine rather than
// hardcoded — the image-build transactions that laid down the OS. Intersecting
// the flagged set with dependency leaves removes transitive noise on principle
// (perl-*, mingw64-*, *-srpm-macros all drop) instead of by name-matching.
type RPMProbe struct{}

func (RPMProbe) Source() string { return "rpm" }

var (
	// "  Install package-1.2-3.fc43.x86_64   User        repo"
	rpmAlteredRe = regexp.MustCompile(`(?m)^\s+Install\s+(\S+?)-\d[^\s]*\s+(\S+)\s`)
	rpmDescRe    = regexp.MustCompile(`(?m)^Description\s*:\s*(.*)$`)
	rpmBeginRe   = regexp.MustCompile(`(?m)^Begin time\s*:\s*(\S+)`)
)

func (p RPMProbe) Enumerate(ctx context.Context) ([]Item, error) {
	if !have("rpm") {
		return nil, nil // not an rpm distro; nothing to say
	}

	installed, err := rpmInstalled(ctx)
	if err != nil {
		return nil, fmt.Errorf("rpm -qa: %w", err)
	}

	// dnf is optional: without it we can still report nothing rather than fail
	// loudly, but with it we get the intent signals that make this probe useful.
	var userFlagged, leaves map[string]bool
	var imageBase map[string]bool
	var direct map[string]rpmOrigin
	if have("dnf") {
		// The trailing \n is load-bearing: without it dnf emits every package
		// name concatenated onto a single line, which parses cleanly into one
		// meaningless token and silently empties the tier-2 set.
		userFlagged = rpmNameSet(ctx, "dnf", "repoquery", "--userinstalled", "--qf", `%{name}\n`, "-C")
		leaves = rpmNameSet(ctx, "dnf", "repoquery", "--leaves", "--qf", `%{name}\n`, "-C")
		imageBase, direct = rpmHistory(ctx)
	}

	out := []Item{}
	for name, meta := range installed {
		prov, origin, date := "", "", meta.date
		if d, ok := direct[name]; ok {
			// Named on a real `dnf install` command line: proof of intent.
			prov, origin = ProvDirect, d.cmd
			if d.date != "" {
				date = d.date
			}
		} else if userFlagged[name] && leaves[name] && !imageBase[name] {
			// Flagged user-installed, nothing depends on it, and it wasn't part
			// of the OS image. Real, but inferred rather than witnessed.
			prov = ProvFlagged
		} else {
			continue // base OS or a dependency — not a tool the user chose
		}
		out = append(out, Item{
			Source:      "rpm",
			Key:         name,
			Name:        name,
			Version:     meta.version,
			InstalledAt: date,
			Provenance:  prov,
			Origin:      origin,
		})
	}

	names := make([]string, len(out))
	for i, it := range out {
		names[i] = it.Key
	}
	if cmds := rpmCommands(ctx, names); cmds != nil {
		for i := range out {
			out[i].Commands = cmds[out[i].Key]
		}
	}
	return out, nil
}

// binDirs are the paths whose contents are things you type.
var binDirs = []string{"/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/bin/", "/sbin/"}

// rpmCommands maps each package to the command names it installs.
//
// A package is rarely typed by its own name: ripgrep ships `rg`, bind-utils ships
// `dig` and `nslookup`. Usage ranking searches for what a human writes, so
// without this the most-used tools on the box score zero. One `rpm -q
// --filesbypkg` call covers every package we emit (~0.8 s), which is why this is
// done here in bulk rather than per item.
func rpmCommands(ctx context.Context, names []string) map[string][]string {
	if len(names) == 0 {
		return nil
	}
	out, err := run(ctx, "rpm", append([]string{"-q", "--filesbypkg"}, names...)...)
	if err != nil && out == "" {
		return nil
	}
	cmds := map[string][]string{}
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if len(f) != 2 {
			continue // a path with a space in it is not a command name
		}
		pkg, path := f[0], f[1]
		for _, d := range binDirs {
			if rest, ok := strings.CutPrefix(path, d); ok && rest != "" && !strings.Contains(rest, "/") {
				if rest != pkg { // the same-name case is already covered by Name
					cmds[pkg] = append(cmds[pkg], rest)
				}
				break
			}
		}
	}
	return cmds
}

type rpmMeta struct{ version, date string }

func rpmInstalled(ctx context.Context) (map[string]rpmMeta, error) {
	out, err := run(ctx, "rpm", "-qa", "--qf", `%{name}\t%{version}\t%{installtime}\n`)
	if err != nil {
		return nil, err
	}
	m := map[string]rpmMeta{}
	for _, l := range lines(out) {
		f := strings.Split(l, "\t")
		if len(f) < 3 {
			continue
		}
		date := ""
		if ts, err := strconv.ParseInt(f[2], 10, 64); err == nil && ts > 0 {
			date = time.Unix(ts, 0).Format("2006-01-02")
		}
		m[f[0]] = rpmMeta{version: f[1], date: date}
	}
	return m, nil
}

func rpmNameSet(ctx context.Context, name string, args ...string) map[string]bool {
	out, err := run(ctx, name, args...)
	if err != nil {
		return nil
	}
	set := map[string]bool{}
	for _, l := range lines(out) {
		set[l] = true
	}
	return set
}

type rpmOrigin struct{ cmd, date string }

// rpmHistory walks the dnf transaction log once, returning the image-build
// baseline and the packages a human explicitly asked for.
func rpmHistory(ctx context.Context) (imageBase map[string]bool, direct map[string]rpmOrigin) {
	imageBase, direct = map[string]bool{}, map[string]rpmOrigin{}

	list, err := run(ctx, "dnf", "history", "list")
	if err != nil {
		return
	}
	var ids []string
	for _, l := range lines(list) {
		f := strings.Fields(l)
		if len(f) > 0 && isDigits(f[0]) {
			ids = append(ids, f[0])
		}
	}

	for _, id := range ids {
		select {
		case <-ctx.Done():
			return
		default:
		}
		info, err := run(ctx, "dnf", "history", "info", id)
		if err != nil {
			continue
		}
		cmd := ""
		if m := rpmDescRe.FindStringSubmatch(info); m != nil {
			cmd = strings.TrimSpace(m[1])
		}
		date := ""
		if m := rpmBeginRe.FindStringSubmatch(info); m != nil {
			date = m[1]
		}
		altered := rpmAlteredRe.FindAllStringSubmatch(info, -1)

		// The OS image build: kiwi writes its config path into the command line.
		// Detecting it this way rather than by transaction number survives a
		// re-imaged machine or a rebuilt history database.
		if strings.Contains(cmd, "kiwi") || strings.Contains(cmd, "/builddir/") {
			for _, m := range altered {
				imageBase[m[1]] = true
			}
			continue
		}
		// Only installs express intent. `dnf upgrade` pulling in a new kernel
		// says nothing about what the user wanted.
		if !strings.Contains(cmd, "install") {
			continue
		}
		for _, m := range altered {
			if m[2] != "User" {
				continue // dependency dragged in by the real request
			}
			if _, seen := direct[m[1]]; !seen {
				direct[m[1]] = rpmOrigin{cmd: cmd, date: date}
			}
		}
		// Also credit every package *named on the command line*. rpm records a
		// Reason of Dependency for a package that was already installed when the
		// transaction ran, so `dnf install gcc-c++ gdb cmake ...` leaves gdb
		// looking like a dependency even though the user typed it by name.
		// Typing it is the intent signal; the reason code is bookkeeping.
		for _, tok := range installArgs(cmd) {
			if _, seen := direct[tok]; !seen {
				direct[tok] = rpmOrigin{cmd: cmd, date: date}
			}
		}
	}
	return
}

// installArgs extracts candidate package names from a dnf/yum command line.
// Callers must intersect the result with the installed set: this deliberately
// over-collects rather than trying to model dnf's full argument grammar.
func installArgs(cmd string) []string {
	fields := strings.Fields(cmd)
	var out []string
	seenVerb := false
	for _, f := range fields {
		if !seenVerb {
			if f == "install" || f == "in" {
				seenVerb = true
			}
			continue
		}
		// Flags, local files, URLs and group specs are not package names.
		if strings.HasPrefix(f, "-") || strings.Contains(f, "/") ||
			strings.HasPrefix(f, "@") || strings.Contains(f, "://") {
			continue
		}
		out = append(out, f)
	}
	return out
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
