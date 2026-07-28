# toolprint

> **Know what's installed on your machine, and what you actually use.**

![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Go 1.21+](https://img.shields.io/badge/Go-1.21%2B-00ADD8?logo=go&logoColor=white)
![dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)
![platform: Linux](https://img.shields.io/badge/platform-Linux-lightgrey.svg)

![toolprint's inventory, ranked by what you actually use](docs/inventory.png)

`toolprint` enumerates the tools installed across every package manager and
loose-binary directory on a Linux box, joins them against descriptions you write,
and ranks them by real evidence of use so the things you reach for float to the
top. It runs as a small loopback-only web dashboard, and it also surfaces your
`systemd --user` services, because that's where it grew up.

It is deliberately a reference implementation you adapt, not a turnkey app. The
interesting parts (the probe model, the usage-ranking trick, the
derived-vs-authored split) are portable. The specific probes are tuned to one
machine and are meant to be swapped for yours. `toolprint init` does most of that
swap for you by inspecting your system, and the rest is editing one JSON file.

Written in Go, standard library only. No dependencies, one static binary.

---

## The idea

Every "what's installed here?" script drifts out of date the moment you install
something it didn't anticipate, because the list is authored by hand. toolprint
splits the problem in two:

> **Enumeration is derived. Annotation is authored. The gap between them is the product.**

- **Enumeration** is what's installed. It gets rediscovered from the machine on
  every run by a set of *probes*, and it is disposable: throw it away and
  re-derive it.
- **Annotation** is what a thing is for. It is prose only a human can write, and it
  lives in a catalog a probe never touches.
- Joining them yields three states. The useful one is **installed but nobody has
  said what it's for**, which is your actual documentation backlog, made visible
  instead of silently missing.

There is a fourth question too, "which of these do I actually use?", and it gets
answered the same derived way: by a usage score computed from evidence rather
than guessed.

---

## Quick start

```sh
go build -o toolprint ./cmd/toolprint

./toolprint init          # inspect this machine, write a starter config
./toolprint collect       # run once, print a summary + the top tools by use
./toolprint serve         # open http://127.0.0.1:8750
```

`init` writes `~/.config/toolprint/config.json` describing what it found: which
package managers you have, which tool directories exist, and which usage signals
are available. That file is the thing you edit to fit toolprint to you. Preview it
without writing anything:

```sh
./toolprint init -print
```

---

## Adapt it to your machine

This is the point of the project. Full guide in [docs/ADAPTING.md](docs/ADAPTING.md).
The short version:

| You want to… | Do this |
|---|---|
| Add a directory of binaries (`~/.cargo/bin`, `/opt/…`) | add an entry to `dirs` in the config |
| Track a hand-installed app no package manager knows (Burp, an SDK) | add its path to `manual` |
| Fix a mis-ranked common word (`code`, `make`) | add it to `usage.stoplist` |
| Rank by shell history instead of Claude transcripts | it happens automatically; see Usage below |
| Support a package manager toolprint doesn't | write a ~30-line probe; [ADAPTING.md](docs/ADAPTING.md) shows the interface |

A probe is any type with two methods:

```go
type Probe interface {
	Source() string
	Enumerate(ctx context.Context) ([]Item, error)
}
```

That is the whole extension surface. Everything shipped (rpm, dpkg, pacman,
flatpak, pip, npm, `~/.local/bin`, arbitrary directories, manual paths) is just an
implementation of it.

---

## What's portable vs. what's mine

Being honest about this up front, because it decides how much you'll change:

| Portable as-is | Tuned to one setup (expect to change) |
|---|---|
| The probe interface, collector, catalog, join model | The default directory list and `manual` paths |
| Config + `init` detection | The RPM provenance rule (tuned for image-based Fedora; degrades elsewhere) |
| Usage ranking (transcripts / history / GNOME / atime) | The primary usage signal (Claude Code transcripts; most people use history) |
| The loopback security model | The stoplist (tuned to one corpus's false positives) |
| dpkg + pacman probes (written, but tested only on Fedora) | |

If you run Debian/Ubuntu or Arch, the package probe exists but has been exercised
only on Fedora. It's the first thing to sanity-check, and PRs are welcome.

---

## Usage ranking

The "most used" score blends whatever signals your config enables. Each one is
optional and independent, and every score ships its own breakdown (hover a bar in
the UI, or read the `-v` output of `collect`), because a number you can't
interrogate gets ignored.

- **Shell history** (`~/.bash_history`, `~/.zsh_history`, fish). The first token
  of each line is a command you typed. For most people this is the primary signal.
  One honest caveat: history is usually capped and has no timestamps, so it's a
  floor, not a ceiling.
- **Claude Code transcripts** (`~/.claude/projects`). If you drive tools through an
  agent, this is a far richer record than history, because it captures tools
  invoked inside scripts and pipelines. It stays off unless the directory exists.
- **GNOME app usage**. GNOME already tracks GUI-app usage with decay, and toolprint
  reads it for the apps that history and transcripts can't see.
- **atime**. Last-access time, capped, and used for recency only. On modern
  `relatime` mounts it resolves to about a day, so it's a tiebreak rather than a
  frequency.

The trick that makes this work: toolprint does not parse your commands to find
tool names (that just yields `cd`, `ls`, `git`). It uses the enumerated inventory
as a vocabulary and scans the usage sources for those names instead. That
inversion is only possible because enumeration is complete first, and it's the
payoff of doing enumeration properly.

Authored intent always wins: star an item (`Favorite`) and it sorts above every
computed score.

---

## Security model

toolprint can start and stop your services, so it is deliberately conservative and
never leaves the loopback interface:

- **Binds `127.0.0.1` only.**
- **Host allow-list.** Every request must carry a loopback `Host`, which blocks
  DNS-rebinding attacks against a localhost service.
- **CSRF defenses on every state-changing POST.** A custom `X-Toolprint` header
  (which a cross-origin page can't set without a preflight toolprint never
  approves) plus a same-origin `Origin` check.
- **The catalog is only ever written by an explicit annotate request.** Never by a
  probe, and never by a collection, so your descriptions can't be clobbered by
  enumeration.

There is no authentication because there is no remote surface. If something can
reach `127.0.0.1` on your machine, it is already you.

---

## Run it as a service

```sh
cp toolprint.service ~/.config/systemd/user/
# edit WorkingDirectory if you cloned elsewhere
systemctl --user daemon-reload
systemctl --user enable --now toolprint.service
```

The unit rebuilds on start, so a `git pull` plus `systemctl --user restart
toolprint.service` deploys a new version. Collection is on-demand (the **Collect
now** button, or `toolprint collect` from a timer if you want it scheduled).

---

## Commands

```
toolprint [serve]   run the local dashboard (default)     http://127.0.0.1:8750
toolprint init      detect this machine, write a config   (-print, -force)
toolprint collect   run one collection, print a summary   (-v for the backlog)

-addr    listen address for serve (default 127.0.0.1:8750)
-config  config path (default ~/.config/toolprint/config.json)
```

Storage: config in `~/.config/toolprint/`, the authored catalog beside it (back
this one up, it's the only thing that can't be re-derived), and the disposable
snapshot cache in `~/.local/state/toolprint/`.

---

## Design notes

The reasoning behind the probe model, the RPM provenance rule, and the
usage-ranking measurements is written up in [docs/DESIGN.md](docs/DESIGN.md).

## License

MIT. See [LICENSE](LICENSE).
