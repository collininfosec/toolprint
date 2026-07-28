package inventory

import (
	"bytes"
	"context"
	"encoding/xml"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Usage ranks an item by evidence that it is actually used.
//
// Usage is *derived*, exactly like enumeration: it is recomputed from the machine
// on every collection and lives in the snapshot, never the catalog. The authored
// counterpart is Annotation.Favorite, which always outranks any computed score —
// same split as the rest of the system (see docs/inventory-spec.md).
type Usage struct {
	Score    float64            `json:"score"`               // 0..100
	LastUsed string             `json:"last_used,omitempty"` // YYYY-MM-DD
	Signals  map[string]float64 `json:"signals,omitempty"`   // why it scored what it did
}

// Tuning. These are the knobs; everything else is mechanism.
const (
	// minNameLen: names under 3 chars ("go", "rg" is 2) collide with prose noise
	// at a rate no weighting can rescue. maxNameLen rejects hashes and base64.
	minNameLen = 3
	maxNameLen = 64

	// invocationWeight scores a name found at the head of a real shell command far
	// above a mere mention. Invocations are rare and precise; mentions are common
	// and noisy, so the two are counted separately rather than averaged.
	invocationWeight = 3.0

	// transcriptHalfLife decays a session's contribution by its age, so "most used"
	// means recently-and-often rather than ever.
	transcriptHalfLife = 60 * 24 * time.Hour
	// recencyHalfLife shapes the final recency multiplier.
	recencyHalfLife = 30 * 24 * time.Hour

	// atimeCap bounds what recency alone can claim. /home is btrfs+relatime, so
	// atime resolves to about a day and proves contact, not frequency — it may
	// nudge an item up the list but must never top it.
	atimeCap = 0.25

	// recencyFloor keeps a heavily-used-but-cold tool visible instead of zeroing it.
	recencyFloor = 0.6

	usageScanTimeout = 90 * time.Second
)

// stoplist holds names that are also ordinary words in English, source code or
// log output. They are not excluded — that would erase real tools — they forfeit
// their *mention* credit and are ranked on invocations alone. `curl` and `make`
// keep every real command and lose the prose; `code` and `node`, whose apparent
// frequency came from `(code, {` and `from 'node:path'` in files being edited,
// collapse to their true invocation counts.
var stoplist = map[string]bool{
	"code": true, "make": true, "time": true, "file": true, "files": true,
	"host": true, "hosts": true, "list": true, "find": true, "sort": true,
	"test": true, "tests": true, "data": true, "info": true, "name": true,
	"type": true, "run": true, "new": true, "set": true, "get": true,
	"key": true, "url": true, "json": true, "csv": true, "sdk": true,
	"less": true, "more": true, "which": true, "tree": true, "top": true,
	"man": true, "cat": true, "head": true, "tail": true, "echo": true,
	"date": true, "kill": true, "link": true, "mount": true, "view": true,
	"open": true, "read": true, "write": true, "dev": true, "lib": true,
	"bin": true, "src": true, "doc": true, "docs": true, "log": true,
	"logs": true, "size": true, "node": true, "python": true, "curl": true,
	"git": true, "man-db": true, "core": true, "base": true, "text": true,
	"tools": true, "script": true, "scripts": true, "config": true,
	"cli": true, "app": true, "web": true, "api": true, "main": true,
	"all": true, "out": true, "tmp": true, "var": true, "etc": true,
	"usr": true, "home": true, "user": true, "root": true, "null": true,
	"true": true, "false": true, "line": true, "path": true, "value": true,
	"content": true, "input": true, "output": true, "error": true, "status": true,
	"result": true, "message": true, "count": true, "total": true, "version": true,
}

// gnomeAliases overrides the generic desktop-id reduction where its last-segment
// heuristic produces a poor name. An id ending in a UI-toolkit suffix such as
// ".gtk" or ".qt", for example, would reduce to the toolkit rather than the app.
// Add entries as you hit them; empty is a fine default.
var gnomeAliases = map[string]string{}

// UsageScanner computes usage for a set of items. Now is indirected so tests can
// pin the clock; everything here is time-relative.
type UsageScanner struct {
	Home string
	Now  time.Time
	// TranscriptGlobs are glob patterns for machine-readable records of what ran
	// (Claude Code transcripts by default). Empty disables the signal.
	TranscriptGlobs []string
	// HistoryFiles are shell history files; the first token of each line counts
	// as an invocation. Empty disables the signal.
	HistoryFiles []string
	// GnomeState is the path to GNOME Shell's usage file, or "" to disable.
	GnomeState string
	// Atime enables the capped last-access recency signal.
	Atime bool
	// ExtraStop are additional stoplist words, merged with the built-in list.
	ExtraStop []string

	stop map[string]bool // built in Scan: builtin stoplist ∪ ExtraStop
}

// NewUsageScanner builds a scanner from a UsageConfig. Paths are ~-expanded here
// because filepath.Glob and os.ReadFile take ~ literally — a hand-written config
// using "~/.claude/..." would otherwise match nothing and silently disable the
// signal, which is exactly the kind of quiet failure this tool exists to avoid.
func NewUsageScanner(home string, now time.Time, u UsageConfig) UsageScanner {
	return UsageScanner{
		Home: home, Now: now,
		TranscriptGlobs: expandAll(home, u.TranscriptGlobs),
		HistoryFiles:    expandAll(home, u.HistoryFiles),
		GnomeState:      gnomeStatePath(home, u.Gnome),
		Atime:           u.Atime,
		ExtraStop:       u.Stoplist,
	}
}

func expandAll(home string, paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = expand(home, p)
	}
	return out
}

func gnomeStatePath(home string, on bool) string {
	if !on {
		return ""
	}
	return filepath.Join(home, ".local", "share", "gnome-shell", "application_state")
}

// Scan returns usage keyed by Item.ID(). It never fails: a missing corpus, an
// unreadable state file or an expired context degrades the ranking rather than
// the collection. An inventory with no usage data is still a correct inventory —
// every enabled signal is optional and independent.
func (s UsageScanner) Scan(ctx context.Context, items []Item) map[string]Usage {
	if s.Now.IsZero() {
		s.Now = Now()
	}
	s.stop = make(map[string]bool, len(stoplist)+len(s.ExtraStop))
	for w := range stoplist {
		s.stop[w] = true
	}
	for _, w := range s.ExtraStop {
		s.stop[strings.ToLower(strings.TrimSpace(w))] = true
	}

	ctx, cancel := context.WithTimeout(ctx, usageScanTimeout)
	defer cancel()

	vocab := vocabulary(items)
	hits := s.scanTranscripts(ctx, vocab)
	hits = s.scanHistory(vocab, hits)

	// Normalise GNOME scores against every app it tracks, not just the ones we
	// enumerated. The browser and terminal dominate that field and are not
	// inventory items; measuring against the matched subset alone would hand a
	// perfect 100 to whichever GUI app happened to be catalogued.
	var gnome map[string]gnomeApp
	maxG := 0.0
	if s.GnomeState != "" {
		allApps := readGnomeState(s.GnomeState)
		for _, g := range allApps {
			if g.score > maxG {
				maxG = g.score
			}
		}
		gnome = matchGnome(items, allApps)
	}

	return s.blend(items, vocab, hits, gnome, maxG)
}

// ---- vocabulary -------------------------------------------------------------

// vocabulary maps a searchable name to every item it credits.
//
// This inversion is the whole trick. Parsing commands *into* tool names yields
// cd, ssh, echo and git — the shell's vocabulary, not the user's. Searching the
// corpus *for names we already enumerated* yields the actual tools, and it is
// only possible because v2's enumeration is complete. It is the payoff of the
// rebuild, not an independent feature.
func vocabulary(items []Item) map[string][]string {
	v := map[string][]string{}
	add := func(name, id string) {
		t := strings.ToLower(strings.TrimSpace(name))
		if !usableToken(t) {
			return
		}
		for _, have := range v[t] {
			if have == id {
				return
			}
		}
		v[t] = append(v[t], id)
	}
	for _, it := range items {
		id := it.ID()
		add(it.Name, id)
		add(it.Key, id)
		// Only a file's basename is a command you can type. A directory's is not:
		// crediting @supabase/cli for every occurrence of "cli" put an npm package
		// at the top of the first run with 46,690 phantom hits.
		if it.Path != "" {
			if fi, err := os.Stat(it.Path); err == nil && fi.Mode().IsRegular() {
				add(filepath.Base(it.Path), id)
			}
		}
		// Commands is what rescues packages whose binary is named differently:
		// ripgrep ships rg, bind-utils ships dig. Without it they score zero.
		for _, c := range it.Commands {
			add(c, id)
		}
	}
	return v
}

func usableToken(t string) bool {
	if len(t) < minNameLen || len(t) > maxNameLen {
		return false
	}
	letter := false
	for i := 0; i < len(t); i++ {
		c := t[i]
		if !tokenByte(c) {
			return false
		}
		if c >= 'a' && c <= 'z' {
			letter = true
		}
	}
	return letter
}

// tokenByte defines the token grammar. Keeping '.', '-', '_' and '+' inside a
// token is deliberate: it makes "backup-db.sh" one token rather than three, so a
// first-party script is countable the same way a package is.
func tokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '_' || c == '.' || c == '+' || c == '-'
}

// ---- transcript corpus ------------------------------------------------------

type tokenHits struct {
	Mentions    float64 // undecayed, so a human can sanity-check the number
	Invocations float64 // undecayed
	Weighted    float64 // decayed and weighted: what actually ranks
	LastSeen    int64   // unix
}

// scanTranscripts counts vocabulary hits across the Claude Code transcripts.
//
// Where an agent transcript exists, it is a strong usage signal: a durable record
// of the work itself. Shell history is not a full substitute, since it is usually
// capped, timestamp-less, and omits any tooling driven through scripts and agents
// rather than typed.
//
// Two signals come out of it, and the difference matters. In one real corpus of
// roughly 244 MB, only about 2.4 MB was actual shell, and the heaviest-used tools
// never appeared at a command head at all, because they run inside scripts and
// other programs rather than at a prompt. So invocations are precise but sparse,
// while mentions measure how much a tool features in the work, which is often the
// better "most used" proxy. Both are kept; neither is trusted alone.
//
// Cost discipline matters: ~240 MB per scan. One byte-level pass for mentions,
// then a second pass over just the command spans, with the map lookup done on the
// raw slice so an already-lowercase token costs no allocation. The obvious
// implementation — one regex per name over the corpus — does not finish.
func (s UsageScanner) scanTranscripts(ctx context.Context, vocab map[string][]string) map[string]tokenHits {
	var files []string
	for _, g := range s.TranscriptGlobs {
		m, _ := filepath.Glob(g)
		files = append(files, m...)
	}
	if len(files) == 0 {
		return nil
	}

	// Cheap rejection: most tokens in the corpus cannot start any known name.
	var firstByte [256]bool
	for t := range vocab {
		firstByte[t[0]] = true
	}

	workers := runtime.NumCPU() / 2
	if workers < 2 {
		workers = 2
	}
	if workers > 6 { // each worker holds one whole file; the largest is ~38 MB
		workers = 6
	}

	var (
		mu    sync.Mutex
		total = map[string]tokenHits{}
		wg    sync.WaitGroup
		next  = make(chan string)
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range next {
				local, mtime := scanFile(path, vocab, &firstByte)
				if len(local) == 0 {
					continue
				}
				decay := halfLifeDecay(s.Now.Sub(mtime), transcriptHalfLife)
				mu.Lock()
				for tok, c := range local {
					h := total[tok]
					h.Mentions += float64(c.mentions)
					h.Invocations += float64(c.invocations)
					m := float64(c.mentions)
					if s.stop[tok] {
						m = 0 // ranked on real invocations alone
					}
					h.Weighted += decay * (m + invocationWeight*float64(c.invocations))
					if mtime.Unix() > h.LastSeen {
						h.LastSeen = mtime.Unix()
					}
					total[tok] = h
				}
				mu.Unlock()
			}
		}()
	}
	for _, f := range files {
		select {
		case <-ctx.Done():
		case next <- f:
			continue
		}
		break // context expired: stop feeding, keep what we have
	}
	close(next)
	wg.Wait()
	return total
}

// scanHistory counts vocabulary hits in shell history. Every line is a command
// the user typed, so its first token is an invocation — a direct if coarse
// usage signal, and the *primary* one for anyone without a transcript corpus.
//
// It contributes frequency but never a "last used" date: shell history carries
// no reliable timestamp (and is usually capped), so its counts are undecayed and
// LastSeen is left untouched. That is the honest ceiling of the signal.
func (s UsageScanner) scanHistory(vocab map[string][]string, hits map[string]tokenHits) map[string]tokenHits {
	if len(s.HistoryFiles) == 0 {
		return hits
	}
	if hits == nil {
		hits = map[string]tokenHits{}
	}
	for _, path := range s.HistoryFiles {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			cmd := firstCommandToken(line)
			if cmd == "" {
				continue
			}
			if _, ok := vocab[cmd]; !ok {
				continue
			}
			h := hits[cmd]
			h.Invocations++
			h.Weighted += invocationWeight
			hits[cmd] = h
		}
	}
	return hits
}

// firstCommandToken extracts the invoked command from a history line, skipping
// zsh's extended-history timestamp prefix, leading env assignments, and a
// leading sudo, and reducing an absolute path to its basename.
func firstCommandToken(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	// zsh extended history: ": <start>:<elapsed>;<command>"
	if line[0] == ':' {
		if i := strings.IndexByte(line, ';'); i >= 0 {
			line = line[i+1:]
		}
	}
	fields := strings.Fields(line)
	i := 0
	for i < len(fields) && (fields[i] == "sudo" || strings.Contains(fields[i], "=")) {
		i++
	}
	if i >= len(fields) {
		return ""
	}
	tok := fields[i]
	if j := strings.LastIndexByte(tok, '/'); j >= 0 {
		tok = tok[j+1:]
	}
	return strings.ToLower(tok)
}

type posCount struct{ mentions, invocations int }

// commandMarker is how the Bash tool serialises into a transcript. Finding the
// span it opens is what separates "a name appearing in a file being edited" from
// "a command that ran". If the format ever changes, invocations drop to zero and
// the ranking degrades to mentions-only rather than breaking.
var commandMarker = []byte(`"command":"`)

func scanFile(path string, vocab map[string][]string, firstByte *[256]bool) (map[string]posCount, time.Time) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, time.Time{}
	}
	buf, err := os.ReadFile(path)
	if err != nil {
		return nil, time.Time{}
	}
	out := map[string]posCount{}

	each(buf, vocab, firstByte, func(key string, _ int) {
		c := out[key]
		c.mentions++
		out[key] = c
	})
	for _, span := range commandSpans(buf) {
		scanShell(span, vocab, firstByte, func(key string) {
			c := out[key]
			c.invocations++
			out[key] = c
		})
	}
	return out, fi.ModTime()
}

// each calls fn for every buffer token that is in the vocabulary.
func each(buf []byte, vocab map[string][]string, firstByte *[256]bool, fn func(key string, start int)) {
	n := len(buf)
	for i := 0; i < n; {
		if !tokenByte(buf[i]) {
			i++
			continue
		}
		start := i
		for i < n && tokenByte(buf[i]) {
			i++
		}
		if key, ok := lookup(buf[start:i], vocab, firstByte); ok {
			fn(key, start)
		}
	}
}

// lookup resolves a raw token slice against the vocabulary. The []byte->string
// conversion inside a map index does not allocate; the lowercase copy is only
// paid for on the rare mixed-case token that could still be a hit.
func lookup(tok []byte, vocab map[string][]string, firstByte *[256]bool) (string, bool) {
	if len(tok) < minNameLen || len(tok) > maxNameLen || !firstByte[lower(tok[0])] {
		return "", false
	}
	if _, ok := vocab[string(tok)]; ok {
		return string(tok), true
	}
	for _, c := range tok {
		if c >= 'A' && c <= 'Z' {
			l := strings.ToLower(string(tok))
			if _, ok := vocab[l]; ok {
				return l, true
			}
			return "", false
		}
	}
	return "", false
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

// commandSpans returns the JSON string values of every "command" key: the raw
// shell that was actually executed. Escapes are skipped so an embedded \" does
// not end the span early.
func commandSpans(buf []byte) [][]byte {
	var out [][]byte
	for p := 0; p < len(buf); {
		k := bytes.Index(buf[p:], commandMarker)
		if k < 0 {
			break
		}
		start := p + k + len(commandMarker)
		j := start
		for j < len(buf) {
			if buf[j] == '\\' {
				j += 2
				continue
			}
			if buf[j] == '"' {
				break
			}
			j++
		}
		if j > len(buf) {
			j = len(buf)
		}
		out = append(out, buf[start:j])
		p = j + 1
	}
	return out
}

// scanShell reports vocabulary tokens sitting at a command head inside one shell
// string — the start of the span, or just after a pipe, a separator, a
// subshell, or an escaped newline. Quotes are deliberately not command heads:
// inside real shell they are quoting, not invocation.
func scanShell(seg []byte, vocab map[string][]string, firstByte *[256]bool, fn func(key string)) {
	n := len(seg)
	head := true
	for i := 0; i < n; {
		if !tokenByte(seg[i]) {
			switch c := seg[i]; {
			case c == '|' || c == ';' || c == '&' || c == '(' || c == '$':
				head = true
			case c == '\\' && i+1 < n && seg[i+1] == 'n':
				head = true
				i++ // the JSON escape is two bytes
			case c != ' ':
				head = false
			}
			i++
			continue
		}
		start := i
		for i < n && tokenByte(seg[i]) {
			i++
		}
		if head {
			if key, ok := lookup(seg[start:i], vocab, firstByte); ok {
				fn(key)
			}
		}
		head = false
	}
}

// ---- GNOME ------------------------------------------------------------------

type gnomeApp struct {
	score    float64
	lastSeen int64
}

// readGnomeState reads GNOME Shell's own usage tracker, which already applies
// exponential decay. It only knows about GUI apps — nine of them here — but those
// are exactly the ones the transcript corpus cannot see.
func readGnomeState(path string) map[string]gnomeApp {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc struct {
		Contexts []struct {
			Apps []struct {
				ID       string  `xml:"id,attr"`
				Score    float64 `xml:"score,attr"`
				LastSeen int64   `xml:"last-seen,attr"`
			} `xml:"application"`
		} `xml:"context"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil
	}
	out := map[string]gnomeApp{}
	for _, c := range doc.Contexts {
		for _, a := range c.Apps {
			id := strings.TrimSuffix(a.ID, ".desktop")
			if id == "" {
				continue
			}
			cur := out[id]
			if a.Score > cur.score {
				cur.score = a.Score
			}
			if a.LastSeen > cur.lastSeen {
				cur.lastSeen = a.LastSeen
			}
			out[id] = cur
		}
	}
	return out
}

// matchGnome maps desktop ids onto item IDs. A flatpak id matches its item
// exactly; everything else is reduced to a plausible name and matched against the
// enumerated set, so no hardcoded package list is needed.
func matchGnome(items []Item, apps map[string]gnomeApp) map[string]gnomeApp {
	if len(apps) == 0 {
		return nil
	}
	byName := map[string][]string{}
	for _, it := range items {
		id := it.ID()
		for _, n := range append([]string{it.Name, it.Key}, it.Commands...) {
			n = strings.ToLower(strings.TrimSpace(n))
			if n != "" {
				byName[n] = append(byName[n], id)
			}
		}
	}

	out := map[string]gnomeApp{}
	credit := func(id string, a gnomeApp) {
		cur := out[id]
		if a.score > cur.score {
			cur.score = a.score
		}
		if a.lastSeen > cur.lastSeen {
			cur.lastSeen = a.lastSeen
		}
		out[id] = cur
	}
	for did, a := range apps {
		if ids, ok := byName[strings.ToLower(did)]; ok { // flatpak: exact app id
			for _, id := range ids {
				credit(id, a)
			}
			continue
		}
		for _, cand := range gnomeCandidates(did) {
			if ids, ok := byName[cand]; ok {
				for _, id := range ids {
					credit(id, a)
				}
				break
			}
		}
	}
	return out
}

// gnomeCandidates reduces "org.mozilla.firefox" to "firefox" and
// "spotify_spotify" to "spotify", in preference order.
func gnomeCandidates(did string) []string {
	var out []string
	if alias, ok := gnomeAliases[did]; ok {
		out = append(out, strings.ToLower(alias))
	}
	s := strings.ToLower(did)
	if i := strings.LastIndex(s, "."); i >= 0 && i+1 < len(s) {
		out = append(out, s[i+1:])
	}
	if i := strings.Index(s, "_"); i > 0 {
		out = append(out, s[:i])
	}
	return append(out, s)
}

// ---- blend ------------------------------------------------------------------

// blend combines the signals into one 0..100 score.
//
// Each frequency signal is log-compressed before normalising: naabu's 4600 hits
// against a tool's 10 is a real difference, but a linear scale renders every item
// below the leader as zero and the ranking becomes unreadable. Signals are
// combined with max() rather than a weighted sum because they are alternatives,
// not components — a GUI app has no transcript presence and must not be penalised
// for it. Recency then scales the result, and every input is kept in Signals so
// the ranking can be argued with instead of merely trusted.
func (s UsageScanner) blend(items []Item, vocab map[string][]string, hits map[string]tokenHits, gnome map[string]gnomeApp, maxG float64) map[string]Usage {
	type acc struct {
		weighted    float64
		mentions    float64
		invocations float64
		lastSeen    int64
	}
	per := map[string]*acc{}
	for tok, h := range hits {
		for _, id := range vocab[tok] {
			a := per[id]
			if a == nil {
				// -1 rather than 0: a stoplisted name with no invocations scores
				// exactly 0, and a plain `>` comparison would then never record
				// its counts, hiding the evidence that explains the ranking.
				a = &acc{weighted: -1}
				per[id] = a
			}
			// An item credited by several names (ripgrep via both "ripgrep" and
			// "rg") takes the best one, not the sum: summing would reward a
			// package merely for shipping many binaries.
			if h.Weighted > a.weighted {
				a.weighted = h.Weighted
				a.mentions = h.Mentions
				a.invocations = h.Invocations
			}
			if h.LastSeen > a.lastSeen {
				a.lastSeen = h.LastSeen
			}
		}
	}

	maxW := 0.0
	for _, a := range per {
		if a.weighted > maxW {
			maxW = a.weighted
		}
	}

	out := make(map[string]Usage, len(items))
	for _, it := range items {
		id := it.ID()
		u := Usage{Signals: map[string]float64{}}

		var lastSeen int64
		tn := 0.0
		if a := per[id]; a != nil {
			tn = norm(a.weighted, maxW)
			u.Signals["mentions"] = math.Round(a.mentions)
			if a.invocations > 0 {
				u.Signals["invocations"] = math.Round(a.invocations)
			}
			u.Signals["weighted"] = round2(a.weighted)
			lastSeen = a.lastSeen
		}
		gn := 0.0
		if g, ok := gnome[id]; ok {
			gn = norm(g.score, maxG)
			u.Signals["gnome"] = round2(g.score)
			if g.lastSeen > lastSeen {
				lastSeen = g.lastSeen
			}
		}
		an := 0.0
		if at, ok := s.atime(it.Path); ok {
			age := s.Now.Sub(at)
			an = halfLifeDecay(age, recencyHalfLife)
			u.Signals["atime_days"] = math.Round(age.Hours() / 24)
			if at.Unix() > lastSeen {
				lastSeen = at.Unix()
			}
		}

		base := math.Max(tn, math.Max(gn, atimeCap*an))
		rec := 0.0
		if lastSeen > 0 {
			t := time.Unix(lastSeen, 0)
			rec = halfLifeDecay(s.Now.Sub(t), recencyHalfLife)
			u.LastUsed = t.Format("2006-01-02")
		}
		u.Score = round2(100 * base * (recencyFloor + (1-recencyFloor)*rec))
		if len(u.Signals) == 0 {
			u.Signals = nil
		}
		out[id] = u
	}
	return out
}

// atime returns a path's access time only when the signal is enabled.
func (s UsageScanner) atime(path string) (time.Time, bool) {
	if !s.Atime {
		return time.Time{}, false
	}
	return accessTime(path)
}

// norm log-compresses a raw count against the field's maximum.
func norm(v, max float64) float64 {
	if v <= 0 || max <= 0 {
		return 0
	}
	return math.Log1p(v) / math.Log1p(max)
}

// halfLifeDecay is 1 at age zero and halves every half-life. Negative ages
// (a file stamped in the future) clamp to 1 rather than exceeding it.
func halfLifeDecay(age, halfLife time.Duration) float64 {
	if age <= 0 {
		return 1
	}
	return math.Pow(0.5, age.Seconds()/halfLife.Seconds())
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }

// ApplyUsage attaches computed usage to joined entries. Favorite is authored and
// therefore not touched here — the UI sorts favorites above the computed order.
func ApplyUsage(entries []Entry, usage map[string]Usage) {
	for i := range entries {
		if u, ok := usage[entries[i].ID]; ok {
			entries[i].Usage = u
		}
	}
}
