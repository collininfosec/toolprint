# Adapting toolprint to your machine

toolprint ships tuned for one Linux box. This guide is how you make it yours.
There are two levels: **editing the config** (which covers almost everything) and
**writing a probe** (for a source toolprint doesn't know).

Start by generating a config from your own machine:

```sh
toolprint init          # writes ~/.config/toolprint/config.json
toolprint init -print   # or just preview what it detected
```

Then edit that file. Everything below is a field in it.

---

## The config file

```jsonc
{
  "dirs":     [ { "name": "...", "path": "...", "mode": "..." } ],
  "manual":   [ "~/path/to/thing", ... ],
  "packages": { "rpm": true, "dpkg": false, "pacman": false,
                "flatpak": true, "pip": true, "npm": true, "localbin": true },
  "usage":    { "transcript_globs": [...], "history_files": [...],
                "gnome": true, "atime": true, "stoplist": [...] },
  "addr":     "127.0.0.1:8750"
}
```

Paths may start with `~` for your home directory. A leading `_readme` key is
written by `init` and ignored on load, so you can delete it.

### `dirs`: directories of tools

Most "install methods" are really "a directory you drop things into." Each entry
becomes one probe.

```jsonc
{ "name": "cargo", "path": "~/.cargo/bin", "mode": "executables" }
```

- **`name`**: the source label these items get (`cargo:ripgrep`). Keep it stable,
  because it becomes part of each item's catalog key, so renaming it orphans the
  descriptions you wrote for that source.
- **`path`**: absolute, or `~`-relative.
- **`mode`**: how the directory is read.
  - `executables`: only executable regular files. Right for `~/go/bin`,
    `~/.cargo/bin`, `~/bin`.
  - `entries`: every top-level entry, directories included. Right for a place where
    a "tool" is a cloned repo, like `~/tools` or `/opt`.
  - `scripts`: executables plus `.sh`/`.py`/`.pl`/`.rb` files even without the
    execute bit, skipping build detritus. Right for a personal scripts folder.

`init` already added the standard ones it found (`~/go/bin`, `~/.cargo/bin`,
`/opt`, and so on). Add whatever it missed.

### `manual`: things no package manager knows

Vendor tarballs, AppImages, SDK trees, a GUI app under `/opt`. Each path becomes
one item, named by its basename.

```jsonc
"manual": [
  "~/BurpSuitePro",
  "~/Android/Sdk/platform-tools/adb",
  "~/Android/Sdk/emulator/emulator"
]
```

Point at a whole tree (`~/Android/Sdk`) for one item, *or* at individual binaries
inside it when those are what you actually invoke by name and want to describe
separately. A configured path that doesn't exist is silently skipped, so it's safe
to list things that may not be present.

### `packages`: system package managers

`init` sets these from what's on your `PATH`; normally exactly one of
`rpm`/`dpkg`/`pacman` is true. Turn off any you don't want enumerated.

- **`rpm`**: Fedora/RHEL. See the note on provenance tuning below.
- **`dpkg`**: Debian/Ubuntu, via `apt-mark showmanual`.
- **`pacman`**: Arch, via `pacman -Qe`.
- **`flatpak`**, **`pip`** (user, top-level), **`npm`** (global).
- **`localbin`**: `~/.local/bin`, with pip console scripts attributed back to the
  package that installed them (so `frida-ps` folds under `frida-tools` instead of
  cluttering the list).

### `usage`: the ranking signals

Each is independent; enable what applies. See the Usage section of the README for
what each measures and its honest limits.

```jsonc
"usage": {
  "transcript_globs": ["~/.claude/projects/*/*.jsonl"],
  "history_files":    ["~/.bash_history", "~/.zsh_history"],
  "gnome":            true,
  "atime":            true,
  "stoplist":         ["myproject", "acme"]
}
```

- **`transcript_globs`**: glob patterns for machine-readable run records. Empty
  disables the signal. The default is Claude Code transcripts; point it at anything
  else line-oriented that records commands.
- **`history_files`**: shell history. The primary signal if you don't have a
  transcript corpus.
- **`gnome`**: read GNOME's app-usage tracker (GUI apps, GNOME only).
- **`atime`**: capped last-access recency.
- **`stoplist`**: words that are also ordinary English or source tokens and so
  score falsely high on incidental mentions. A stoplisted name is ranked on real
  *invocations* only. The built-in list covers the common ones (`code`, `make`,
  `curl`, `node`, and so on); add project names or acronyms that are noisy in
  *your* corpus.

---

## Tuning the RPM provenance rule

The hardest probe is rpm, because Fedora flags its entire base image as
"user-installed." toolprint separates real choices from the base image by
subtracting a baseline it derives from the machine, specifically the image-build
transactions in `dnf history`, detected by the `kiwi` / `/builddir/` markers an
image build leaves on its command line.

That heuristic is tuned for **image-based Fedora** (Silverblue, Kinoite, uBlue, and
friends). On a package-based Fedora Workstation there is no such transaction, so
the baseline is empty and the probe falls back to "user-installed and a dependency
leaf", which is noisier but not wrong. If your rpm list is too noisy or too sparse,
this rule (in `internal/inventory/probe_rpm.go`) is what to adjust. The logic is
commented with why each step exists.

---

## Writing a probe

When no directory or package toggle fits (a language ecosystem toolprint doesn't
know, a private registry, a custom install location with special rules), write a
probe. The interface is two methods:

```go
type Probe interface {
	Source() string                                  // stable label, e.g. "gem"
	Enumerate(ctx context.Context) ([]Item, error)   // read-only discovery
}
```

An `Item` is one enumerated thing:

```go
Item{
	Source:      "gem",              // matches Source()
	Key:         "rubocop",          // stable identity; Source+Key is the catalog key
	Name:        "rubocop",          // display name
	Version:     "1.60.0",           // optional
	Path:        "/…/bin/rubocop",   // optional; enables the atime signal
	Provenance:  ProvDirect,         // direct | flagged | present: how sure we are
	Commands:    []string{"rubocop"},// names it's invoked by, if different from Name
}
```

Rules that keep a probe well-behaved:

1. **Read-only.** A probe never installs, removes, or writes anything, and never
   touches the catalog.
2. **Stable `Key`.** `Source + ":" + Key` is how annotations are matched. Key off
   the most durable identifier (package name, app id, basename), never a version or
   a full path. Changing how you derive `Key` orphans every description for that
   source.
3. **Absent tool is not an error.** If your probe shells out, guard with
   `have("gem")` and return `nil, nil` when it's missing, so it's silent on
   machines without it.
4. **Populate `Commands`** when the command differs from the package name
   (`ripgrep` ships `rg`). It's what lets usage ranking find the tool under the name
   you actually type.

Then register it: add a toggle to `PackageConfig` and a line to `ProbesFromConfig`
in `internal/inventory/config.go`, or just append it to the slice if it's not
config-driven. Look at `probe_arch.go` for the smallest complete example (~60 lines
including comments).

---

## Where things live

| Path | What |
|---|---|
| `~/.config/toolprint/config.json` | this file: enumeration + usage config |
| `~/.config/toolprint/inventory-catalog.json` | your authored descriptions (**back this up**) |
| `~/.local/state/toolprint/inventory-snapshot.json` | disposable cache; safe to delete |

The catalog is the only irreplaceable artifact. Everything else toolprint can
rebuild from your machine in about ten seconds.
