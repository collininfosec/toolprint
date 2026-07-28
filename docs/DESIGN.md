# Design notes

Why toolprint is built the way it is. If you just want to use or adapt it, the
README and [ADAPTING.md](ADAPTING.md) are enough; this is the reasoning for the
curious and for anyone extending it.

## The core split

A "what's installed here" list that a human maintains is wrong the day after it's
written, because the world changes and the list doesn't. The fix is to stop
authoring the list and start *deriving* it:

> Enumeration is derived. Annotation is authored. The gap between them is the product.

- **Probes** rediscover what's installed on every run. Their output is a cache you
  can delete and regenerate.
- **The catalog** holds prose (what a thing is *for*) that no machine can
  regenerate. A probe never writes it.
- **Join** them and every item lands in one of three states:
  - `documented`: enumerated and annotated.
  - `undocumented`: enumerated, no description yet. This is the work queue: the
    tools you have but never wrote down, made visible.
  - `orphaned`: annotated but no longer enumerated. Something was uninstalled, so
    it's surfaced for you to delete the note rather than silently dropped.

The whole product is making that middle state visible and workable.

## Probes

Each install method is one `Probe`, with two read-only methods, `Source()` and
`Enumerate()`. A `Collector` runs them concurrently and merges the results.

One property matters more than it looks: **a failing probe holds its source's
items from the last snapshot instead of reporting zero.** Without that, a
transient failure of (say) the package manager would empty an entire source, flip
dozens of items to `orphaned`, and invite you to delete good annotations. A dead
probe must look like a dead probe, never like a mass uninstall.

### The provenance problem

Some sources make "did the user choose this?" easy (installing a flatpak is always
deliberate). System package managers make it hard, because they don't cleanly
separate what you asked for from what the OS shipped.

- **rpm**: `dnf history` is precise but incomplete (some packages have no history
  entry at all); `--userinstalled` is complete but returns hundreds because Fedora
  flags the whole base image. Neither works alone. toolprint takes both and
  subtracts a baseline it *derives from the machine* (the image-build
  transactions, detected by the markers a `kiwi` build leaves on its command line)
  rather than hardcoding a package list. It's tuned for image-based Fedora and
  degrades, rather than breaks, elsewhere. See ADAPTING.md.
- **dpkg**: `apt-mark showmanual` gives the manual/auto split directly.
- **pacman**: `pacman -Qe` gives explicitly-installed directly.

Provenance is recorded per item as `direct` (named on a real install command),
`flagged` (the package db calls it user-installed), or `present` (it's just on
disk), so the UI can rank confident discoveries above speculative ones.

## Usage ranking

The list is long, and alphabetical order is unreadable. Ranking by evidence of use
makes it navigable. Usage is *derived*, exactly like enumeration, so it lives in
the snapshot and never the catalog. The one authored counterpart is a `Favorite`
flag that outranks any computed score.

### The inversion

The naive approach, parsing your shell commands to extract the program names,
yields `cd`, `ls`, `ssh`, `git`: the shell's vocabulary, not yours. toolprint
inverts it: use the **enumerated inventory as a vocabulary** and scan the usage
sources *for those names*. This is only possible once enumeration is complete,
which is what makes it the payoff of doing enumeration properly rather than a
separate feature.

### Signals, and an honest measurement

Signals are combined with `max()`, not a weighted sum, because they're
alternatives, not components: a GUI app has no shell presence and mustn't be
penalised for it. Each is log-compressed before normalising, because the gap
between thousands of hits and ten is real but a linear scale renders everything
below the leader as zero.

Two counts come out of a text corpus, and measuring them changed the design. In
one real transcript corpus of roughly 244 MB, only about 2.4 MB was actual shell,
and the heaviest-used tools never appeared at a command prompt at all, because
they run inside scripts and other programs. So:

- **invocations** (a name at a command head) are precise but sparse.
- **mentions** (a name anywhere) are noisy but measure how much a tool features in
  the work, which is the better "most used" proxy when tools aren't typed directly.

Both are kept; neither is trusted alone. A **stoplist** handles names that are also
ordinary words (`code`, `make`, `curl`): they forfeit mention-credit and rank on
invocations only. In that same corpus, `code` fell from the top ten (on around
12,000 incidental mentions, mostly source being edited) to mid-pack on its few
dozen real invocations.

### When shell history is the wrong primary signal

Shell history is the obvious first signal, but it can also be the worst one
available, depending on how you work. It is usually capped, has no timestamps, and
misses any tooling you drive through scripts or an agent rather than typing. On a
machine like that, its top entries are things like `ll`, `cd`, and `nvim`. For most
people history is exactly right, which is why toolprint ships it as a first-class,
auto-detected signal and simply weights your config toward whatever evidence you
actually have.

## Security

The dashboard can start and stop services, so it never leaves loopback: it binds
`127.0.0.1`, requires a loopback `Host` (anti-DNS-rebinding), and gates every
state-changing POST behind a custom header and a same-origin `Origin` (anti-CSRF).
There is no auth, because there is no remote surface. Reaching `127.0.0.1` already
means it's you. The catalog is written only by an explicit annotate request, so
enumeration can never destroy authored prose.

## Non-goals

- Not a package manager: read-only, it never installs or removes anything.
- Not a security scanner: no CVE matching. (It *is* useful for knowing your attack
  surface, but it doesn't judge it.)
- No auto-generated descriptions: an undocumented item stays undocumented until a
  human writes the prose. A plausible-sounding guess is worse than a visible gap.
- No dependencies: Go standard library only.
