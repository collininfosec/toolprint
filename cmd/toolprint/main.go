// toolprint — a loopback-only dashboard for the user's own systemd services.
//
// It discovers services dynamically: every refresh it globs
// ~/.config/systemd/user/*.service, so newly-added units appear on their own
// with no config to maintain. For each unit it shows live state, live memory
// (cgroup MemoryCurrent), a computed live CPU%, listening ports, and the
// ExecStart command — and offers start / stop / restart / pause(freeze) /
// resume(thaw) controls via `systemctl --user`.
//
// Safety: binds 127.0.0.1 only; all requests must carry a loopback Host
// (blocks DNS-rebinding); state-changing POSTs additionally require a custom
// header and a same-origin Origin (blocks drive-by CSRF from the browser).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"toolprint/internal/inventory"
)

// ---- unit discovery ---------------------------------------------------------

func userUnitDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "systemd", "user")
}

// discover returns the basenames of every *.service file the user has created.
// This is the dynamic, auto-growing source of truth.
func discover() []string {
	files, _ := filepath.Glob(filepath.Join(userUnitDir(), "*.service"))
	units := make([]string, 0, len(files))
	seen := map[string]bool{}
	for _, f := range files {
		b := filepath.Base(f)
		if !seen[b] {
			seen[b] = true
			units = append(units, b)
		}
	}
	sort.Strings(units)
	return units
}

func discoverSet() map[string]bool {
	m := map[string]bool{}
	for _, u := range discover() {
		m[u] = true
	}
	return m
}

// ---- systemctl plumbing -----------------------------------------------------

func systemctl(args ...string) (string, error) {
	full := append([]string{"--user"}, args...)
	out, err := exec.Command("systemctl", full...).CombinedOutput()
	return string(out), err
}

var showProps = []string{
	"Description", "LoadState", "ActiveState", "SubState", "UnitFileState",
	"MainPID", "MemoryCurrent", "CPUUsageNSec", "ExecStart",
	"FreezerState", "CanFreeze",
}

func show(unit string) map[string]string {
	out, _ := systemctl("show", unit, "--property="+strings.Join(showProps, ","))
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if i := strings.IndexByte(line, '='); i > 0 {
			m[line[:i]] = strings.TrimSpace(line[i+1:])
		}
	}
	return m
}

// ---- value parsing ----------------------------------------------------------

func parseMem(s string) int64 {
	if s == "" || s == "[not set]" {
		return -1
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v == ^uint64(0) { // ^uint64(0) == infinity/unset sentinel
		return -1
	}
	return int64(v)
}

var argvRe = regexp.MustCompile(`argv\[\]=(.*?) ;`)
var pathRe = regexp.MustCompile(`path=([^ ;]+)`)

// parseExec pulls a human command line out of systemd's ExecStart struct text.
func parseExec(s string) string {
	if m := argvRe.FindStringSubmatch(s); m != nil {
		return strings.TrimSpace(m[1])
	}
	if m := pathRe.FindStringSubmatch(s); m != nil {
		return strings.TrimSpace(m[1])
	}
	return strings.TrimSpace(s)
}

// ---- live CPU% sampling -----------------------------------------------------

type cpuSample struct {
	nsec uint64
	at   time.Time
}

var (
	cpuMu   sync.Mutex
	cpuPrev = map[string]cpuSample{}
)

// cpuPercent turns the monotonic CPUUsageNSec counter into a % by delta over
// wall time since the previous sample. Returns -1 until it has two samples.
func cpuPercent(unit string, cur uint64) float64 {
	cpuMu.Lock()
	defer cpuMu.Unlock()
	now := time.Now()
	prev, ok := cpuPrev[unit]
	cpuPrev[unit] = cpuSample{cur, now}
	if !ok {
		return -1
	}
	dt := now.Sub(prev.at).Seconds()
	if dt <= 0 || cur < prev.nsec {
		return -1
	}
	return (float64(cur-prev.nsec) / 1e9) / dt * 100
}

// ---- listening ports (MainPID -> [addr:port]) -------------------------------

var pidRe = regexp.MustCompile(`pid=(\d+)`)

func listeningPorts() map[int][]string {
	res := map[int][]string{}
	out, err := exec.Command("ss", "-H", "-ltnp").CombinedOutput()
	if err != nil {
		return res
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		local := f[3] // State Recv-Q Send-Q Local Peer Process...
		for _, m := range pidRe.FindAllStringSubmatch(line, -1) {
			pid, _ := strconv.Atoi(m[1])
			res[pid] = append(res[pid], local)
		}
	}
	return res
}

// ---- model ------------------------------------------------------------------

type Svc struct {
	Unit          string   `json:"unit"`
	Description   string   `json:"description"`
	ActiveState   string   `json:"active_state"`
	SubState      string   `json:"sub_state"`
	UnitFileState string   `json:"unit_file_state"`
	MainPID       int      `json:"main_pid"`
	MemoryBytes   int64    `json:"memory_bytes"`
	CPUPercent    float64  `json:"cpu_percent"`
	Ports         []string `json:"ports"`
	Exec          string   `json:"exec"`
	Frozen        bool     `json:"frozen"`
	Freezable     bool     `json:"freezable"`
}

func gather() []Svc {
	ports := listeningPorts()
	out := []Svc{}
	for _, u := range discover() {
		p := show(u)
		pid, _ := strconv.Atoi(p["MainPID"])
		cpu := -1.0
		if n, err := strconv.ParseUint(p["CPUUsageNSec"], 10, 64); err == nil {
			cpu = cpuPercent(u, n)
		}
		// Frozen state lives in FreezerState, NOT SubState (a frozen service
		// keeps SubState=running). Only offer Pause when the cgroup can freeze.
		frozen := p["FreezerState"] == "frozen" || p["FreezerState"] == "freezing"
		freezable := p["CanFreeze"] == "yes" && p["ActiveState"] == "active" && !frozen
		s := Svc{
			Unit:          u,
			Description:   p["Description"],
			ActiveState:   p["ActiveState"],
			SubState:      p["SubState"],
			UnitFileState: p["UnitFileState"],
			MainPID:       pid,
			MemoryBytes:   parseMem(p["MemoryCurrent"]),
			CPUPercent:    cpu,
			Exec:          parseExec(p["ExecStart"]),
			Frozen:        frozen,
			Freezable:     freezable,
		}
		if pid > 0 {
			s.Ports = ports[pid]
		}
		out = append(out, s)
	}
	return out
}

// ---- action audit log -------------------------------------------------------

// LogEntry is a cockpit action, persisted to disk.
type LogEntry struct {
	Time   string `json:"time"`
	Epoch  int64  `json:"epoch"`
	Verb   string `json:"verb"`
	Unit   string `json:"unit"`
	OK     bool   `json:"ok"`
	Output string `json:"output"`
}

// LogItem is the unified shape returned to the Activity tab: cockpit actions
// and systemd journal lines merged into one time-sorted stream.
type LogItem struct {
	Epoch   int64  `json:"epoch"`
	Time    string `json:"time"`
	Source  string `json:"source"` // "cockpit" | "journal"
	Unit    string `json:"unit"`
	Verb    string `json:"verb"`    // cockpit only
	OK      bool   `json:"ok"`      // cockpit only
	Message string `json:"message"` // journal line, or cockpit output
	Level   string `json:"level"`   // journal priority label
}

const (
	maxLog       = 200
	journalLines = 400
	stampFmt     = "2006-01-02 15:04:05"
)

var (
	logMu   sync.Mutex
	logRing []LogEntry
	logPath string
)

// initLog loads the tail of the persisted action log so the Activity tab keeps
// its history across restarts.
func initLog() {
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, ".local", "state", "toolprint")
	os.MkdirAll(dir, 0o755)
	logPath = filepath.Join(dir, "actions.log")
	data, err := os.ReadFile(logPath)
	if err != nil {
		return
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) > maxLog {
		lines = lines[len(lines)-maxLog:]
	}
	for _, ln := range lines {
		if ln == "" {
			continue
		}
		var e LogEntry
		if json.Unmarshal([]byte(ln), &e) != nil {
			continue
		}
		if e.Epoch == 0 && e.Time != "" { // backfill epoch for pre-existing entries
			if t, err := time.ParseInLocation(stampFmt, e.Time, time.Local); err == nil {
				e.Epoch = t.Unix()
			}
		}
		logRing = append(logRing, e)
	}
}

func appendLog(e LogEntry) {
	logMu.Lock()
	defer logMu.Unlock()
	logRing = append(logRing, e)
	if len(logRing) > maxLog {
		logRing = logRing[len(logRing)-maxLog:]
	}
	if logPath != "" {
		if f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			b, _ := json.Marshal(e)
			f.Write(append(b, '\n'))
			f.Close()
		}
	}
}

// ---- journal reading --------------------------------------------------------

func jstr(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// journalMessage handles MESSAGE being either a string or a byte array (systemd
// emits an int array for non-UTF8 payloads).
func journalMessage(v interface{}) string {
	switch t := v.(type) {
	case string:
		return t
	case []interface{}:
		b := make([]byte, 0, len(t))
		for _, n := range t {
			if f, ok := n.(float64); ok {
				b = append(b, byte(int(f)))
			}
		}
		return string(b)
	}
	return ""
}

var prioLabels = map[string]string{
	"0": "emerg", "1": "alert", "2": "crit", "3": "err",
	"4": "warning", "5": "notice", "6": "info", "7": "debug",
}

// journalItems reads recent journal lines for exactly the user's discovered
// units (one `-u` per unit), scoped to the --user journal.
func journalItems() []LogItem {
	units := discover()
	if len(units) == 0 {
		return nil
	}
	args := []string{"--user", "-o", "json", "--no-pager", "-n", strconv.Itoa(journalLines)}
	for _, u := range units {
		args = append(args, "-u", u)
	}
	out, err := exec.Command("journalctl", args...).Output()
	if err != nil {
		return nil
	}
	items := []LogItem{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var m map[string]interface{}
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		it := LogItem{Source: "journal", OK: true}
		if ts, err := strconv.ParseInt(jstr(m["__REALTIME_TIMESTAMP"]), 10, 64); err == nil {
			it.Epoch = ts / 1000000
			it.Time = time.Unix(it.Epoch, 0).Format(stampFmt)
		}
		it.Unit = jstr(m["_SYSTEMD_USER_UNIT"])
		if it.Unit == "" {
			it.Unit = jstr(m["USER_UNIT"])
		}
		if it.Unit == "" {
			it.Unit = jstr(m["SYSLOG_IDENTIFIER"])
		}
		it.Message = journalMessage(m["MESSAGE"])
		it.Level = prioLabels[jstr(m["PRIORITY"])]
		items = append(items, it)
	}
	return items
}

// handleLog merges cockpit actions with journal lines, newest first.
func handleLog(w http.ResponseWriter, r *http.Request) {
	if !loopbackOnly(w, r) {
		return
	}
	items := journalItems()
	logMu.Lock()
	for _, e := range logRing {
		items = append(items, LogItem{
			Epoch: e.Epoch, Time: e.Time, Source: "cockpit",
			Unit: e.Unit, Verb: e.Verb, OK: e.OK, Message: e.Output,
		})
	}
	logMu.Unlock()
	sort.SliceStable(items, func(i, j int) bool { return items[i].Epoch > items[j].Epoch })
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(items)
}

// ---- HTTP -------------------------------------------------------------------

var allowedHosts = map[string]bool{}
var allowedOrigins = map[string]bool{}

const csrfHeader = "X-Toolprint"

var validVerbs = map[string]bool{
	"start": true, "stop": true, "restart": true, "freeze": true, "thaw": true,
}

// loopbackOnly blocks any request whose Host isn't a known loopback name — the
// cheap defense against DNS-rebinding attacks against a localhost service.
func loopbackOnly(w http.ResponseWriter, r *http.Request) bool {
	if !allowedHosts[r.Host] {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return false
	}
	return true
}

func handleServices(w http.ResponseWriter, r *http.Request) {
	if !loopbackOnly(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(gather())
}

// mutatingPost gates every state-changing endpoint: POST only, plus the CSRF
// defenses — a custom header (unsettable cross-origin without a preflight we
// never approve) and a same-origin Origin when one is present.
func mutatingPost(w http.ResponseWriter, r *http.Request) bool {
	if !loopbackOnly(w, r) {
		return false
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if r.Header.Get(csrfHeader) != "1" {
		http.Error(w, "missing toolprint header", http.StatusForbidden)
		return false
	}
	if o := r.Header.Get("Origin"); o != "" && !allowedOrigins[o] {
		http.Error(w, "bad origin", http.StatusForbidden)
		return false
	}
	return true
}

// ---- inventory v2 -----------------------------------------------------------

// invState is the server's view of the v2 inventory.
//
// The snapshot is the expensive artifact — a collection runs every probe and
// scans ~240 MB of transcripts — so it is read once and re-joined against the
// catalog in microseconds whenever an annotation changes. Nothing here writes the
// catalog except an explicit annotate request.
type invState struct {
	mu     sync.Mutex
	cfg    inventory.Config
	cat    *inventory.Catalog
	catErr string // non-empty means the catalog is unreadable: refuse to write it
	cur    *inventory.Inventory
	warn   string
}

var store invState

// ensure loads the catalog and snapshot on first use. A missing snapshot is not
// an error — it means no collection has run yet, which the UI reports with a
// button rather than a stack trace.
func (s *invState) ensure() {
	if s.cat == nil {
		s.cat = inventory.NewCatalog(inventory.CatalogPath())
		if err := s.cat.Load(); err != nil {
			// Serving an empty catalog would present every documented tool as
			// work to redo, and a subsequent save would make that loss permanent.
			s.catErr = err.Error()
		}
	}
	if s.cur == nil {
		snap, err := inventory.LoadSnapshot(inventory.SnapshotPath())
		if err != nil {
			s.warn = "no collection yet — run one to populate this tab"
			snap = nil
		}
		inv := inventory.FromSnapshot(snap, s.cat)
		s.cur = &inv
	}
}

func (s *invState) get() (inventory.Inventory, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensure()
	warn := s.warn
	if s.catErr != "" {
		warn = "catalog unreadable, annotations disabled: " + s.catErr
	}
	return *s.cur, warn
}

// refresh runs a full collection: probes, usage scan, snapshot write, re-join.
func (s *invState) refresh(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensure()

	home, _ := os.UserHomeDir()
	prev, _ := inventory.LoadSnapshot(inventory.SnapshotPath())
	inv, snap := inventory.Collect(ctx, home, s.cfg, s.cat, prev)
	if err := inventory.SaveSnapshot(inventory.SnapshotPath(), snap); err != nil {
		return fmt.Errorf("collected, but could not save snapshot: %w", err)
	}
	s.cur, s.warn = &inv, ""
	return nil
}

// annotate edits the authored half. It only accepts ids the current collection
// actually knows, so a stray request cannot invent catalog entries.
func (s *invState) annotate(id string, edit func(*inventory.Annotation)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensure()
	if s.catErr != "" {
		return fmt.Errorf("catalog unreadable, refusing to overwrite it: %s", s.catErr)
	}
	known := false
	for _, e := range s.cur.Entries {
		if e.ID == id {
			known = true
			break
		}
	}
	if !known {
		return fmt.Errorf("unknown id %q", id)
	}
	a, _ := s.cat.Get(id)
	edit(&a)
	s.cat.Set(id, a)
	if err := s.cat.Save(); err != nil {
		return err
	}
	inv := inventory.Inventory{}
	snap, _ := inventory.LoadSnapshot(inventory.SnapshotPath())
	inv = inventory.FromSnapshot(snap, s.cat)
	s.cur = &inv
	return nil
}

func handleInventory(w http.ResponseWriter, r *http.Request) {
	if !loopbackOnly(w, r) {
		return
	}
	inv, warn := store.get()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"entries": inv.Entries, "sources": inv.Sources,
		"counts": inv.Counts, "collected": inv.Collected, "warn": warn,
	})
}

// handleInventoryRefresh runs a collection in-process: it is read-only
// enumeration plus one snapshot write, so it needs no external job to schedule
// and nothing to journal beyond the action-log line below.
func handleInventoryRefresh(w http.ResponseWriter, r *http.Request) {
	if !mutatingPost(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()

	start := time.Now()
	err := store.refresh(ctx)
	inv, _ := store.get()
	msg := fmt.Sprintf("collected %d items in %s · %d need a description",
		len(inv.Entries)-inv.Counts[inventory.StateOrphaned],
		time.Since(start).Round(time.Millisecond),
		inv.Counts[inventory.StateUndocumented])
	if err != nil {
		msg = err.Error()
	}
	now := time.Now()
	appendLog(LogEntry{
		Time: now.Format(stampFmt), Epoch: now.Unix(),
		Verb: "collect", Unit: "inventory", OK: err == nil, Output: msg,
	})
	log.Printf("inventory collect -> ok=%v (%s)", err == nil, msg)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"ok": err == nil, "output": msg})
}

// handleAnnotate writes the authored half of the inventory: a purpose, or the
// favorite flag that outranks every computed usage score.
func handleAnnotate(w http.ResponseWriter, r *http.Request) {
	if !mutatingPost(w, r) {
		return
	}
	id := r.FormValue("id")
	err := store.annotate(id, func(a *inventory.Annotation) {
		// Only fields actually present in the form are touched, so the star
		// toggle cannot blank a description written a month ago.
		if v := r.Form["purpose"]; v != nil {
			a.Purpose = strings.TrimSpace(v[0])
		}
		if v := r.Form["favorite"]; v != nil {
			a.Favorite = v[0] == "1"
		}
		if v := r.Form["hide"]; v != nil {
			a.Hide = v[0] == "1"
		}
	})
	out := "ok"
	if err != nil {
		out = err.Error()
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"ok": err == nil, "output": out})
}

func handleAction(w http.ResponseWriter, r *http.Request) {
	if !mutatingPost(w, r) {
		return
	}
	unit := r.FormValue("unit")
	verb := r.FormValue("verb")
	if !validVerbs[verb] {
		http.Error(w, "bad verb", http.StatusBadRequest)
		return
	}
	if !discoverSet()[unit] { // only ever touch the user's own discovered units
		http.Error(w, "unknown unit", http.StatusBadRequest)
		return
	}
	out, err := systemctl(verb, unit)
	output := strings.TrimSpace(out)
	if err != nil && output == "" {
		output = err.Error()
	}
	now := time.Now()
	appendLog(LogEntry{
		Time:   now.Format(stampFmt),
		Epoch:  now.Unix(),
		Verb:   verb,
		Unit:   unit,
		OK:     err == nil,
		Output: output,
	})
	log.Printf("action %s %s -> ok=%v", verb, unit, err == nil)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"ok": err == nil, "output": output})
}

func handleIndex(w http.ResponseWriter, r *http.Request) {
	if !loopbackOnly(w, r) {
		return
	}
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, indexHTML)
}

// runCollect performs one inventory collection and prints a summary. It exists
// as a subcommand rather than a second binary so there is exactly one artifact
// to build and one place the probe set is defined.
func runCollect(cfg inventory.Config, verbose bool) {
	home, _ := os.UserHomeDir()
	cat := inventory.NewCatalog(inventory.CatalogPath())
	if err := cat.Load(); err != nil {
		log.Fatalf("catalog: %v", err)
	}
	prev, _ := inventory.LoadSnapshot(inventory.SnapshotPath())

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	inv, snap := inventory.Collect(ctx, home, cfg, cat, prev)

	if err := inventory.SaveSnapshot(inventory.SnapshotPath(), snap); err != nil {
		log.Printf("warning: could not save snapshot: %v", err)
	}

	fmt.Printf("collected %d items in %s (catalog: %d annotations)\n",
		len(snap.Items), time.Since(start).Round(time.Millisecond), cat.Len())
	fmt.Println()
	for _, s := range inv.Sources {
		status := ""
		if s.Err != "" {
			status = "  ERROR: " + s.Err
			if s.Stale {
				status = "  (stale, held from snapshot) " + s.Err
			}
		}
		fmt.Printf("  %-10s %4d%s\n", s.Source, s.Count, status)
	}
	fmt.Printf("\n  documented   %4d\n  UNDOCUMENTED %4d\n  orphaned     %4d\n  hidden       %4d\n  owned        %4d\n",
		inv.Counts[inventory.StateDocumented], inv.Counts[inventory.StateUndocumented],
		inv.Counts[inventory.StateOrphaned], inv.Counts["hidden"], inv.Counts["owned"])

	fmt.Println("\nmost used:")
	ranked := append([]inventory.Entry(nil), inv.Entries...)
	sort.SliceStable(ranked, func(i, j int) bool { return ranked[i].Usage.Score > ranked[j].Usage.Score })
	for i, e := range ranked {
		if i >= 15 || e.Usage.Score <= 0 {
			break
		}
		fmt.Printf("  %5.1f  %-28s %s\n", e.Usage.Score, e.ID, usageWhy(e.Usage))
	}

	if verbose {
		fmt.Println("\nundocumented:")
		for _, e := range inv.Entries {
			if e.State == inventory.StateUndocumented && !e.Hide {
				fmt.Printf("  %-28s %-9s %s\n", e.ID, e.Provenance, e.Origin)
			}
		}
		fmt.Println("\norphaned:")
		for _, e := range inv.Entries {
			if e.State == inventory.StateOrphaned {
				fmt.Printf("  %-28s %s\n", e.ID, e.Purpose)
			}
		}
	}
}

// usageWhy renders the signal breakdown behind a score. Printing it next to the
// number is what makes the ranking arguable instead of merely trusted.
func usageWhy(u inventory.Usage) string {
	if len(u.Signals) == 0 {
		return ""
	}
	keys := make([]string, 0, len(u.Signals))
	for k := range u.Signals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%g", k, u.Signals[k]))
	}
	return strings.Join(parts, " ") + "  last " + u.LastUsed
}

const usage = `toolprint — inventory the tools installed on your machine, and rank them by use.

Usage:
  toolprint [serve]      run the local dashboard (default)
  toolprint init         detect this machine and write a starter config
  toolprint collect      run one collection, print a summary, exit

Flags:
  -addr    listen address for serve (default 127.0.0.1:8750, loopback only)
  -config  config file (default ~/.config/toolprint/config.json)
  -v       with collect, also list undocumented and orphaned entries
  -print   with init, print the detected config instead of writing it
  -force   with init, overwrite an existing config

Config drives what is enumerated and what counts as usage; run 'init' first,
then edit the file. See docs/ADAPTING.md.
`

func main() {
	log.SetFlags(0)
	fs := flag.NewFlagSet("toolprint", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8750", "listen address (loopback only)")
	configPath := fs.String("config", inventory.ConfigPath(), "config file path")
	verbose := fs.Bool("v", false, "with collect, list undocumented and orphaned entries")
	printOnly := fs.Bool("print", false, "with init, print the config instead of writing it")
	force := fs.Bool("force", false, "with init, overwrite an existing config")
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }

	// Subcommand is the first non-flag arg; default to serve.
	cmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	fs.Parse(args)

	home, _ := os.UserHomeDir()

	if cmd == "init" {
		runInit(*configPath, home, *printOnly, *force)
		return
	}

	// serve and collect both need a config. A missing file is not fatal: fall
	// back to detection so a first run works before `init` has been run.
	cfg, fromDisk, err := inventory.LoadConfig(*configPath, home)
	if err != nil {
		log.Fatalf("config %s: %v", *configPath, err)
	}
	if !fromDisk {
		log.Printf("no config at %s — using detected defaults (run `toolprint init` to customise)", *configPath)
	}
	if cfg.Addr != "" && !flagPassed(fs, "addr") {
		*addr = cfg.Addr
	}

	switch cmd {
	case "collect":
		runCollect(cfg, *verbose)
		return
	case "serve":
		runServe(*addr, cfg)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
}

// flagPassed reports whether a flag was explicitly set, so a config value does
// not silently override a command-line one.
func flagPassed(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// runInit writes (or prints) a config detected from this machine — the piece
// that makes adapting toolprint a matter of editing rather than authoring.
func runInit(path, home string, printOnly, force bool) {
	cfg := inventory.Detect(home)
	if printOnly {
		if err := inventory.WriteConfigTo(os.Stdout, cfg); err != nil {
			log.Fatal(err)
		}
		return
	}
	if _, err := os.Stat(path); err == nil && !force {
		log.Fatalf("config already exists at %s (use -force to overwrite, or -print to preview)", path)
	}
	if err := inventory.SaveConfig(path, cfg); err != nil {
		log.Fatalf("write config: %v", err)
	}
	fmt.Printf("wrote %s\n", path)
	fmt.Printf("  %d package probe(s), %d directory probe(s), usage: %s\n",
		countPackages(cfg.Packages), len(cfg.Dirs), usageSummary(cfg.Usage))
	fmt.Println("Edit it to taste, then run `toolprint collect` or `toolprint serve`.")
}

func runServe(addr string, cfg inventory.Config) {
	port := addr
	if i := strings.LastIndexByte(port, ':'); i >= 0 {
		port = port[i+1:]
	}
	for _, h := range []string{"127.0.0.1:" + port, "localhost:" + port} {
		allowedHosts[h] = true
		allowedOrigins["http://"+h] = true
	}
	store.cfg = cfg

	initLog()

	http.HandleFunc("/", handleIndex)
	http.HandleFunc("/api/services", handleServices)
	http.HandleFunc("/api/action", handleAction)
	http.HandleFunc("/api/log", handleLog)
	http.HandleFunc("/api/inventory", handleInventory)
	http.HandleFunc("/api/inventory/refresh", handleInventoryRefresh)
	http.HandleFunc("/api/inventory/annotate", handleAnnotate)

	log.Printf("toolprint listening on http://%s", addr)
	log.Fatal(http.ListenAndServe(addr, nil))
}

func countPackages(p inventory.PackageConfig) int {
	n := 0
	for _, on := range []bool{p.RPM, p.Dpkg, p.Pacman, p.Flatpak, p.Pip, p.NPM, p.LocalBin} {
		if on {
			n++
		}
	}
	return n
}

func usageSummary(u inventory.UsageConfig) string {
	var on []string
	if len(u.TranscriptGlobs) > 0 {
		on = append(on, "transcripts")
	}
	if len(u.HistoryFiles) > 0 {
		on = append(on, "history")
	}
	if u.Gnome {
		on = append(on, "gnome")
	}
	if u.Atime {
		on = append(on, "atime")
	}
	if len(on) == 0 {
		return "none"
	}
	return strings.Join(on, "+")
}

// ---- frontend (single self-contained page, no external assets) --------------

const indexHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>toolprint</title>
<style>
  :root {
    --bg:#f6f7f9; --card:#fff; --fg:#1a1d21; --muted:#6b7280; --line:#e5e7eb;
    --accent:#2563eb; --green:#16a34a; --blue:#2563eb; --red:#dc2626; --gray:#9ca3af; --amber:#d97706;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg:#0e1116; --card:#171b22; --fg:#e6e8eb; --muted:#9aa4b2; --line:#242a33;
      --accent:#60a5fa; --green:#4ade80; --blue:#60a5fa; --red:#f87171; --gray:#6b7280; --amber:#fbbf24;
    }
  }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--fg);
    font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }
  header { padding:18px 22px 0; border-bottom:1px solid var(--line); }
  .titlerow { display:flex; align-items:baseline; gap:16px; flex-wrap:wrap; }
  h1 { font-size:16px; margin:0; font-weight:600; letter-spacing:.2px; }
  .sub { color:var(--muted); font-size:12.5px; }
  .totals { margin-left:auto; color:var(--muted); font-size:12.5px; }
  .totals b { color:var(--fg); }
  .tabs { display:flex; gap:4px; margin-top:14px; }
  .tab { font:inherit; font-size:13px; padding:7px 14px; border:1px solid var(--line); border-bottom:none;
    background:transparent; color:var(--muted); border-radius:7px 7px 0 0; cursor:pointer; }
  .tab.active { background:var(--card); color:var(--fg); font-weight:600; border-color:var(--line);
    box-shadow:0 1px 0 var(--card); }
  main { padding:16px 22px 40px; }
  .wrap { overflow-x:auto; }
  table { border-collapse:collapse; width:100%; min-width:820px; }
  th,td { text-align:left; padding:9px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
  th { font-size:11px; text-transform:uppercase; letter-spacing:.5px; color:var(--muted); font-weight:600; }
  th.sortable { cursor:pointer; user-select:none; white-space:nowrap; }
  th.sortable:hover { color:var(--accent); }
  th .arrow { color:var(--accent); font-size:10px; }
  td.num { text-align:right; font-variant-numeric:tabular-nums; white-space:nowrap; }
  th.num { text-align:right; }
  .unit { font-weight:600; }
  .desc { color:var(--muted); font-size:12px; }
  .exec { color:var(--muted); font-size:11.5px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
    word-break:break-all; }
  .dot { display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:6px; vertical-align:middle; }
  .badge { font-size:11px; padding:1px 7px; border-radius:10px; border:1px solid var(--line); color:var(--muted); }
  .ports { font-family:ui-monospace,monospace; font-size:11.5px; color:var(--accent); }
  .acts { white-space:nowrap; }
  button.act { font:inherit; font-size:12px; padding:3px 9px; margin:1px 2px; border:1px solid var(--line);
    background:var(--card); color:var(--fg); border-radius:6px; cursor:pointer; }
  button.act:hover { border-color:var(--accent); color:var(--accent); }
  button.act.danger:hover { border-color:var(--red); color:var(--red); }
  .foot { color:var(--muted); font-size:12px; margin-top:14px; }
  .mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }
  .ok { color:var(--green); font-weight:600; }
  .fail { color:var(--red); font-weight:600; }
  .hidden { display:none; }
  .logbar { display:flex; align-items:center; gap:12px; margin-bottom:14px; flex-wrap:wrap; }
  .seg { display:inline-flex; border:1px solid var(--line); border-radius:7px; overflow:hidden; }
  .segbtn { font:inherit; font-size:12.5px; padding:5px 12px; border:none; background:transparent;
    color:var(--muted); cursor:pointer; border-right:1px solid var(--line); }
  .segbtn:last-child { border-right:none; }
  .segbtn.active { background:var(--accent); color:#fff; font-weight:600; }
  .search { font:inherit; font-size:13px; padding:6px 10px; border:1px solid var(--line); border-radius:7px;
    background:var(--card); color:var(--fg); min-width:260px; flex:1; }
  .search.bad { border-color:var(--red); }
  .count { color:var(--muted); font-size:12px; white-space:nowrap; }
  .badge-src { font-size:10px; padding:1px 7px; border-radius:10px; font-weight:600; text-transform:uppercase; letter-spacing:.3px; }
  .badge-src.cockpit { background:var(--accent); color:#fff; }
  .badge-src.journal { background:var(--line); color:var(--muted); }
  tr.row-cockpit td { background:rgba(37,99,235,.09); }
  tr.row-cockpit td:first-child { border-left:3px solid var(--accent); }
  td.lvl-err, td.lvl-crit, td.lvl-alert, td.lvl-emerg { color:var(--red); }
  td.lvl-warning { color:var(--amber); }
  .jmsg { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11.5px; word-break:break-word; }
  @media (prefers-color-scheme: dark) { tr.row-cockpit td { background:rgba(96,165,250,.13); } }
  .sel { font:inherit; font-size:12.5px; padding:5px 8px; border:1px solid var(--line); border-radius:7px;
    background:var(--card); color:var(--fg); max-width:280px; }
  .pill { font-size:11.5px; padding:2px 9px; border-radius:10px; font-weight:600; white-space:nowrap; }
  .pill.fresh { background:rgba(22,163,74,.14); color:var(--green); }
  .pill.warn  { background:rgba(217,119,6,.16); color:var(--amber); }
  .pill.bad   { background:rgba(220,38,38,.14); color:var(--red); }
  .path { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11.5px; word-break:break-all; }
  td.date { white-space:nowrap; }
  #view-tools table { min-width:1000px; }
  #view-tools td:first-child { min-width:300px; }
  #view-tools td:nth-child(2) { min-width:190px; }
  .path.gone { color:var(--red); }
  .path.here { color:var(--muted); }
  .sec { color:var(--muted); font-size:12px; }
  /* usage ranking */
  td.star, th.star { width:28px; padding-right:0; text-align:center; }
  .fav { font:inherit; font-size:15px; line-height:1; border:none; background:none; cursor:pointer;
    color:var(--line); padding:0; }
  .fav:hover { color:var(--amber); }
  .fav.on { color:var(--amber); }
  .use { display:flex; align-items:center; gap:7px; min-width:104px; }
  .bar { flex:1; height:5px; border-radius:3px; background:var(--line); overflow:hidden; }
  .bar > i { display:block; height:100%; background:var(--accent); }
  .score { font-variant-numeric:tabular-nums; font-size:11.5px; color:var(--muted); width:26px;
    text-align:right; }
  .st { font-size:10px; padding:1px 7px; border-radius:10px; font-weight:600; text-transform:uppercase;
    letter-spacing:.3px; white-space:nowrap; }
  .st.undocumented { background:rgba(217,119,6,.16); color:var(--amber); }
  .st.documented   { background:rgba(22,163,74,.14); color:var(--green); }
  .st.orphaned     { background:rgba(220,38,38,.14); color:var(--red); }
  .prov { font-size:11px; color:var(--muted); }
  .editable { cursor:text; }
  .editable:hover { outline:1px dashed var(--line); outline-offset:2px; }
  td code, .desc code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11.5px;
    background:var(--bg); border:1px solid var(--line); border-radius:4px; padding:0 4px; }
  .flash { position:fixed; right:16px; bottom:16px; max-width:440px; background:var(--card);
    border:1px solid var(--line); border-left:3px solid var(--red); padding:10px 12px; border-radius:8px;
    font-size:12.5px; box-shadow:0 6px 24px rgba(0,0,0,.18); display:none; white-space:pre-wrap; }
  .flash.info { border-left-color:var(--accent); }
</style>
</head>
<body>
<header>
  <div class="titlerow">
    <h1>toolprint</h1>
    <span class="sub">what's installed, what you actually use &middot; and your <code>~/.config/systemd/user</code> services</span>
    <span class="totals" id="totals">&nbsp;</span>
  </div>
  <div class="tabs">
    <button class="tab active" id="tab-services" onclick="setTab('services')">Services</button>
    <button class="tab" id="tab-log" onclick="setTab('log')">Activity log</button>
    <button class="tab" id="tab-tools" onclick="setTab('tools')">Inventory</button>
  </div>
</header>
<main>
  <div id="view-services">
    <div class="wrap">
      <table>
        <thead><tr>
          <th class="sortable" onclick="sortBy('service','Service')">Service <span class="arrow" data-k="service"></span></th>
          <th class="sortable" onclick="sortBy('state','State')">State <span class="arrow" data-k="state"></span></th>
          <th class="sortable" onclick="sortBy('startup','Startup')">Startup <span class="arrow" data-k="startup"></span></th>
          <th class="sortable num" onclick="sortBy('memory','Memory')">Memory <span class="arrow" data-k="memory"></span></th>
          <th class="sortable num" onclick="sortBy('cpu','CPU')">CPU <span class="arrow" data-k="cpu"></span></th>
          <th class="sortable" onclick="sortBy('ports','Ports')">Ports <span class="arrow" data-k="ports"></span></th>
          <th>Controls</th>
        </tr></thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
  </div>
  <div id="view-log" class="hidden">
    <div class="logbar">
      <div class="seg">
        <button class="segbtn active" id="src-both" onclick="setSource('both')">Both</button>
        <button class="segbtn" id="src-cockpit" onclick="setSource('cockpit')">Cockpit only</button>
        <button class="segbtn" id="src-journal" onclick="setSource('journal')">Journal only</button>
      </div>
      <input id="logsearch" class="search" type="text" spellcheck="false"
        placeholder="regex filter — e.g.  2026-07-21 11:3   |   freeze|failed   |   my-service"
        oninput="renderLog()">
      <span class="count" id="logcount"></span>
    </div>
    <div class="wrap">
      <table>
        <thead><tr><th>Time</th><th>Src</th><th>Service</th><th>Detail</th></tr></thead>
        <tbody id="logrows"></tbody>
      </table>
    </div>
  </div>
  <div id="view-tools" class="hidden">
    <div class="logbar">
      <span class="pill" id="toolstale">&nbsp;</span>
      <select id="toolview" class="sel" onchange="renderTools()">
        <option value="active">All tools</option>
        <option value="undocumented">Needs a description</option>
        <option value="documented">Documented</option>
        <option value="orphaned">Orphaned (gone)</option>
        <option value="owned">Console scripts</option>
        <option value="hidden">Hidden</option>
      </select>
      <select id="toolsec" class="sel" onchange="renderTools()"><option value="">All sources</option></select>
      <input id="toolsearch" class="search" type="text" spellcheck="false"
        placeholder="regex filter — e.g.  docker   |   ^~/go/bin   |   python|node"
        oninput="renderTools()">
      <span class="count" id="toolcount"></span>
      <button class="act" onclick="loadTools()">Reload</button>
      <button class="act" onclick="collectTools()">Collect now</button>
    </div>
    <div class="wrap">
      <table>
        <thead><tr>
          <th class="star">&nbsp;</th>
          <th class="sortable" onclick="sortTools('name','Tool')">Tool <span class="tarrow" data-k="name"></span></th>
          <th class="sortable" onclick="sortTools('used','Most used')">Used <span class="tarrow" data-k="used"></span></th>
          <th class="sortable" onclick="sortTools('source','Source')">Source <span class="tarrow" data-k="source"></span></th>
          <th class="sortable" onclick="sortTools('version','Version')">Version <span class="tarrow" data-k="version"></span></th>
          <th class="sortable" onclick="sortTools('installed','Installed')">Installed <span class="tarrow" data-k="installed"></span></th>
          <th>Purpose</th>
        </tr></thead>
        <tbody id="toolrows"></tbody>
      </table>
    </div>
  </div>
  <div class="foot" id="foot">loading&hellip;</div>
</main>
<div class="flash" id="flash"></div>
<script>
function esc(s){ return (s==null?'':String(s)).replace(/[&<>"]/g,function(c){
  return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]; }); }
function mb(b){ if(b==null||b<0) return '&mdash;'; return (b/1048576).toFixed(1)+' MB'; }
function cpu(p){ if(p==null||p<0) return '&mdash;'; return p.toFixed(1)+'%'; }
function dotColor(s){
  if(s.frozen) return 'var(--blue)';
  if(s.sub_state==='running') return 'var(--green)';
  if(s.active_state==='failed') return 'var(--red)';
  if(s.sub_state==='exited') return 'var(--amber)';
  return 'var(--gray)';
}
function stateLabel(s){
  if(s.frozen) return 'frozen';
  return esc(s.active_state)+(s.sub_state && s.sub_state!==s.active_state ? ' ('+esc(s.sub_state)+')' : '');
}
function flash(msg, kind){
  var f=document.getElementById('flash');
  f.className='flash '+(kind||'error'); f.innerHTML=esc(msg); f.style.display='block';
  clearTimeout(f._t); f._t=setTimeout(function(){ f.style.display='none'; }, kind==='info'?2500:6000);
}

// ---- tabs ----
var TABS=['services','log','tools'];
var currentTab='services';
function setTab(name){
  if(TABS.indexOf(name)<0) name='services';
  currentTab=name;
  if(location.hash.slice(1)!==name) location.hash=name; // deep-linkable, survives reload
  TABS.forEach(function(t){
    document.getElementById('view-'+t).classList.toggle('hidden', t!==name);
    document.getElementById('tab-'+t).classList.toggle('active', t===name);
  });
  // The inventory is a once-a-day file: fetch it on first view, then only on
  // demand. Everything else is live and gets the shared poll.
  if(name==='tools'){ if(!toolsLoaded) loadTools(); else renderTools(); }
  else refresh();
}

// ---- sorting ----
var sortKey='service', sortDir='asc', lastServices=[];
function sortVal(s, key){
  switch(key){
    case 'service': return s.unit;
    case 'state':   return s.active_state+' '+s.sub_state;
    case 'startup': return s.unit_file_state||'';
    case 'memory':  return s.memory_bytes;
    case 'cpu':     return s.cpu_percent;
    case 'ports':   return (s.ports&&s.ports[0])||'';
  }
  return '';
}
function sortBy(key, label){
  if(key===sortKey){ sortDir=(sortDir==='asc'?'desc':'asc'); }
  else { sortKey=key; sortDir='asc'; }
  renderServices(lastServices);
  flash('Sorted by '+label+' ('+(sortDir==='asc'?'ascending':'descending')+')', 'info');
}
function applySort(list){
  var num=(sortKey==='memory'||sortKey==='cpu'), dir=(sortDir==='asc'?1:-1);
  return list.slice().sort(function(a,b){
    var va=sortVal(a,sortKey), vb=sortVal(b,sortKey);
    if(num) return (va-vb)*dir;
    return String(va).localeCompare(String(vb))*dir;
  });
}
function updateArrows(){
  var arrows=document.querySelectorAll('.arrow');
  for(var i=0;i<arrows.length;i++){
    arrows[i].textContent = (arrows[i].getAttribute('data-k')===sortKey) ? (sortDir==='asc'?'▲':'▼') : '';
  }
}

// ---- actions (confirm on every verb) ----
var verbLabel={start:'Start',stop:'Stop',restart:'Restart',freeze:'Pause (freeze)',thaw:'Resume',
  collect:'Collect inventory'};
function confirmMsg(verb, name){
  var extra = verb==='stop' ? '\n\nThis will terminate the service.'
            : verb==='freeze' ? '\n\nIt keeps its state but stops using CPU.'
            : verb==='restart' ? '\n\nThe service will briefly drop.' : '';
  return verbLabel[verb]+' “'+name+'” ?'+extra;
}
function act(unit, verb){
  var name=unit.replace(/\.service$/,'');
  if(!confirm(confirmMsg(verb, name))) return;
  fetch('/api/action', {method:'POST',
    headers:{'X-Toolprint':'1','Content-Type':'application/x-www-form-urlencoded'},
    body:'unit='+encodeURIComponent(unit)+'&verb='+encodeURIComponent(verb)})
   .then(function(r){ return r.json().catch(function(){ return {ok:false, output:'HTTP '+r.status}; }); })
   .then(function(j){
     if(!j.ok) flash(verb+' '+name+' failed:\n'+j.output);
     else flash(verbLabel[verb]+' → '+name+' ✓', 'info');
     loadServices();
   })
   .catch(function(e){ flash(String(e)); });
}
function btn(unit, verb, label, cls){
  return '<button class="act '+(cls||'')+'" onclick="act(\''+unit+'\',\''+verb+'\')">'+label+'</button>';
}
function controls(s){
  var u=s.unit, active=(s.active_state==='active'), out='';
  if(!active) out+=btn(u,'start','Start');
  if(active && !s.frozen) out+=btn(u,'restart','Restart');
  if(s.freezable) out+=btn(u,'freeze','Pause');
  if(s.frozen) out+=btn(u,'thaw','Resume');
  if(active) out+=btn(u,'stop','Stop','danger');
  return out || '<span class="desc">&mdash;</span>';
}
function renderServices(list){
  lastServices=list;
  var rows='', totMem=0, running=0;
  applySort(list).forEach(function(s){
    if(s.memory_bytes>0) totMem+=s.memory_bytes;
    if(s.sub_state==='running') running++;
    var ports=(s.ports&&s.ports.length)? '<span class="ports">'+esc(s.ports.join(', '))+'</span>' : '<span class="desc">&mdash;</span>';
    rows+='<tr>'
      +'<td><div class="unit">'+esc(s.unit.replace(/\.service$/,''))+'</div>'
        +'<div class="desc">'+esc(s.description)+'</div>'
        +'<div class="exec">'+esc(s.exec)+'</div></td>'
      +'<td><span class="dot" style="background:'+dotColor(s)+'"></span>'+stateLabel(s)
        +(s.main_pid>0?' <span class="desc">pid '+s.main_pid+'</span>':'')+'</td>'
      +'<td><span class="badge">'+esc(s.unit_file_state||'?')+'</span></td>'
      +'<td class="num">'+mb(s.memory_bytes)+'</td>'
      +'<td class="num">'+cpu(s.cpu_percent)+'</td>'
      +'<td>'+ports+'</td>'
      +'<td class="acts">'+controls(s)+'</td>'
      +'</tr>';
  });
  document.getElementById('rows').innerHTML=rows;
  document.getElementById('totals').innerHTML='<b>'+running+'</b> running &middot; <b>'+list.length+'</b> services &middot; <b>'+(totMem/1048576).toFixed(0)+' MB</b> live';
  document.getElementById('foot').textContent='updated '+new Date().toLocaleTimeString();
  updateArrows();
}
var logSource='both', allLog=[];
function setSource(s){
  logSource=s;
  ['both','cockpit','journal'].forEach(function(k){
    document.getElementById('src-'+k).classList.toggle('active', k===s);
  });
  renderLog();
}
// matcherFor returns a predicate from a search box: a case-insensitive regex,
// or (if the pattern is not yet valid regex) a plain substring test so partial
// typing still filters. Invalid-regex marks the box red without breaking search.
function matcherFor(id){
  var el=document.getElementById(id), q=el.value;
  if(!q){ el.classList.remove('bad'); return function(){ return true; }; }
  try { var re=new RegExp(q,'i'); el.classList.remove('bad'); return function(s){ return re.test(s); }; }
  catch(e){ el.classList.add('bad'); var lq=q.toLowerCase(); return function(s){ return s.toLowerCase().indexOf(lq)>=0; }; }
}
function renderLog(){
  var match=matcherFor('logsearch'), shown=0, rows='';
  allLog.forEach(function(e){
    if(logSource!=='both' && e.source!==logSource) return;
    var unit=(e.unit||'').replace(/\.service$/,'');
    var hay=e.time+' '+e.source+' '+unit+' '+(e.verb||'')+' '+(e.message||'');
    if(!match(hay)) return;
    shown++;
    var detail = e.source==='cockpit'
      ? esc(verbLabel[e.verb]||e.verb)+' &mdash; '+(e.ok?'<span class="ok">ok</span>':'<span class="fail">failed</span>')
        +(e.message?' &middot; <span class="desc">'+esc(e.message)+'</span>':'')
      : '<span class="jmsg">'+esc(e.message)+'</span>';
    var lvlAttr = (e.source==='journal' && e.level) ? ' class="lvl-'+e.level+'"' : '';
    var srcBadge='<span class="badge-src '+e.source+'">'+e.source+'</span>';
    rows+='<tr class="row-'+e.source+'">'
      +'<td class="mono">'+esc(e.time)+'</td>'
      +'<td>'+srcBadge+'</td>'
      +'<td class="mono">'+esc(unit)+'</td>'
      +'<td'+lvlAttr+'>'+detail+'</td>'
      +'</tr>';
  });
  document.getElementById('logrows').innerHTML = rows || '<tr><td colspan="4" class="desc">No matching entries.</td></tr>';
  document.getElementById('logcount').textContent='showing '+shown+' of '+allLog.length;
  document.getElementById('foot').textContent='log updated '+new Date().toLocaleTimeString();
}
function loadServices(){
  fetch('/api/services').then(function(r){ return r.json(); }).then(renderServices)
    .catch(function(e){ document.getElementById('foot').textContent='error: '+e; });
}
function loadLog(){
  fetch('/api/log').then(function(r){ return r.json(); }).then(function(d){ allLog=d||[]; renderLog(); })
    .catch(function(e){ document.getElementById('foot').textContent='error: '+e; });
}

// ---- tools inventory (v2: enumerated by probes, annotated by hand) ----
var toolsLoaded=false, inv={entries:[],counts:{}}, toolSortKey='used', toolSortDir='desc';

// md renders the note's inline markdown. esc() runs FIRST, so the only tags
// that reach the DOM are the two this function inserts.
function md(s){
  return esc(s).replace(/` + "`" + `([^` + "`" + `]+)` + "`" + `/g,'<code>$1</code>')
               .replace(/\*\*([^*]+)\*\*/g,'<strong>$1</strong>');
}
function tval(v){
  if(!v||v==='—'||v==='unknown') return '<span class="desc">&mdash;</span>';
  return esc(v);
}
function toolSortVal(e,key){
  if(key==='name')      return (e.name||'').toLowerCase();
  if(key==='source')    return e.source||'';
  if(key==='version')   return e.version||'';
  if(key==='installed') return e.installed_at||'';
  return '';
}
function sortTools(key,label){
  if(key===toolSortKey){ toolSortDir=(toolSortDir==='asc'?'desc':'asc'); }
  else { toolSortKey=key; toolSortDir=(key==='used'?'desc':'asc'); }
  renderTools();
  flash('Sorted by '+label+' ('+(toolSortDir==='asc'?'ascending':'descending')+')','info');
}
// staleness surfaces a collection that has quietly gone cold, so the tab can
// never present months-old enumeration as current.
function staleness(iso){
  if(!iso) return {cls:'bad', txt:'never collected'};
  var h=(Date.now()-new Date(iso).getTime())/3600000, age;
  if(h<1) age=Math.max(0,Math.round(h*60))+'m';
  else if(h<48) age=h.toFixed(1)+'h';
  else age=Math.round(h/24)+'d';
  if(h>336) return {cls:'bad',  txt:'stale — collected '+age+' ago'};
  if(h>72)  return {cls:'warn', txt:'aging — collected '+age+' ago'};
  return {cls:'fresh', txt:'fresh — collected '+age+' ago'};
}
// usedCell renders the computed rank. The signal breakdown goes in the tooltip
// on purpose: a score you cannot interrogate gets ignored, which is exactly how
// the v1 note died.
function usedCell(e){
  var u=e.usage||{}, s=u.score||0, g=u.signals||{}, sig=[];
  Object.keys(g).sort().forEach(function(k){ sig.push('  '+k+' = '+g[k]); });
  var tip='score '+s.toFixed(1)+'/100'
    +(u.last_used?'\nlast seen '+u.last_used:'')
    +(sig.length?'\n\nevidence:\n'+sig.join('\n'):'\n\nno usage evidence found');
  return '<div class="use" title="'+esc(tip)+'">'
    +'<span class="bar"><i style="width:'+Math.max(0,Math.min(100,s)).toFixed(0)+'%"></i></span>'
    +'<span class="score">'+(s>0?s.toFixed(0):'&mdash;')+'</span></div>';
}
function favCell(e){
  return '<button class="fav'+(e.favorite?' on':'')+'" data-act="fav" data-id="'+esc(e.id)+'"'
    +' data-on="'+(e.favorite?'1':'0')+'" title="'
    +(e.favorite?'Pinned to the top — click to unpin':'Pin to the top, above any computed score')
    +'">'+(e.favorite?'★':'☆')+'</button>';
}
// whereCell shows what the item actually is: where it lives, what it is invoked
// as when that differs from its name, and why we believe it was installed.
function whereCell(e){
  var out='';
  if(e.path) out+='<div class="path here">'+esc(e.path)+'</div>';
  if(e.commands && e.commands.length) out+='<div class="prov">runs as '+esc(e.commands.join(', '))+'</div>';
  if(e.owner) out+='<div class="prov">from '+esc(e.owner)+'</div>';
  else if(e.origin) out+='<div class="prov">'+esc(e.origin)+'</div>';
  return out;
}
function fillSections(){
  var sel=document.getElementById('toolsec'), keep=sel.value, seen={}, list=[];
  (inv.entries||[]).forEach(function(e){ if(!seen[e.source]){ seen[e.source]=1; list.push(e.source); } });
  list.sort();
  var html='<option value="">All sources</option>';
  list.forEach(function(s){ html+='<option value="'+esc(s)+'">'+esc(s)+'</option>'; });
  sel.innerHTML=html; sel.value=keep;
}
// inView decides which of the three join states (plus the two buckets that are
// not outstanding work) the current filter wants.
function inView(e, view){
  var owned=!!e.owner && e.state==='undocumented';
  if(view==='hidden') return !!e.hide;
  if(e.hide) return false;
  if(view==='owned') return owned;
  if(owned) return false;
  if(view==='active') return true;
  return e.state===view;
}
function renderTools(){
  var match=matcherFor('toolsearch'), src=document.getElementById('toolsec').value;
  var view=document.getElementById('toolview').value;
  var list=(inv.entries||[]).slice(), dir=(toolSortDir==='asc'?1:-1), rows='', shown=0;
  list.sort(function(a,b){
    // A pinned favorite outranks every computed score — authored intent wins.
    if(toolSortKey==='used'){
      if(!!a.favorite!==!!b.favorite) return a.favorite?-1:1;
      var sa=(a.usage&&a.usage.score)||0, sb=(b.usage&&b.usage.score)||0;
      if(sa!==sb) return (sa-sb)*dir;
      return String(a.name).localeCompare(String(b.name));
    }
    var va=toolSortVal(a,toolSortKey), vb=toolSortVal(b,toolSortKey);
    if(va===vb) return String(a.name).localeCompare(String(b.name));
    return String(va).localeCompare(String(vb))*dir;
  });
  list.forEach(function(e){
    if(!inView(e,view)) return;
    if(src && e.source!==src) return;
    var hay=[e.name,e.id,e.source,e.purpose,e.category,e.path,e.origin,e.owner,e.provenance,
             (e.commands||[]).join(' '),(e.tags||[]).join(' ')].join(' ');
    if(!match(hay)) return;
    shown++;
    var purpose=e.purpose ? md(e.purpose)
      : '<span class="desc">&mdash; click to describe</span>';
    rows+='<tr>'
      +'<td class="star">'+favCell(e)+'</td>'
      +'<td><div class="unit">'+esc(e.name)+' <span class="st '+esc(e.state)+'">'+esc(e.state)+'</span></div>'
        +whereCell(e)+'</td>'
      +'<td>'+usedCell(e)+'</td>'
      +'<td class="sec">'+esc(e.source)+'</td>'
      +'<td>'+tval(e.version)+'</td>'
      +'<td class="mono date">'+tval(e.installed_at)+'</td>'
      +'<td class="desc editable" data-act="purpose" data-id="'+esc(e.id)+'">'+purpose+'</td>'
      +'</tr>';
  });
  document.getElementById('toolrows').innerHTML = rows ||
    '<tr><td colspan="7" class="desc">'+esc(inv.warn||'No matching tools.')+'</td></tr>';
  var c=inv.counts||{};
  document.getElementById('toolcount').textContent='showing '+shown+' of '+(inv.entries||[]).length
    +' · '+(c.undocumented||0)+' need a description'
    +((c.orphaned||0)?' · '+c.orphaned+' orphaned':'');
  var st=staleness(inv.collected);
  var pill=document.getElementById('toolstale');
  pill.className='pill '+st.cls; pill.textContent=st.txt;
  pill.title='Enumeration is derived — probes rediscover it on every collection.\n'
    +'Descriptions and pins are authored and live in the catalog, which no probe writes.\n'
    +'"Collect now" re-runs the probes and recomputes usage.';
  var arr=document.querySelectorAll('.tarrow');
  for(var i=0;i<arr.length;i++){
    arr[i].textContent=(arr[i].getAttribute('data-k')===toolSortKey)?(toolSortDir==='asc'?'▲':'▼'):'';
  }
  var srcs=(inv.sources||[]).filter(function(s){ return s.err; });
  document.getElementById('foot').textContent=(inv.entries||[]).length+' items from '
    +(inv.sources||[]).length+' sources'
    +(srcs.length?' ('+srcs.length+' probe error'+(srcs.length===1?'':'s')+')':'')
    +' · read '+new Date().toLocaleTimeString();
}
function loadTools(){
  fetch('/api/inventory').then(function(r){ return r.json(); }).then(function(d){
    inv=d||{entries:[],counts:{}}; toolsLoaded=true;
    if(inv.warn) flash(inv.warn);
    fillSections(); renderTools();
  }).catch(function(e){ document.getElementById('foot').textContent='error: '+e; });
}
function annotate(id, params){
  var body='id='+encodeURIComponent(id);
  Object.keys(params).forEach(function(k){ body+='&'+k+'='+encodeURIComponent(params[k]); });
  return fetch('/api/inventory/annotate', {method:'POST',
    headers:{'X-Toolprint':'1','Content-Type':'application/x-www-form-urlencoded'}, body:body})
   .then(function(r){ return r.json().catch(function(){ return {ok:false, output:'HTTP '+r.status}; }); })
   .then(function(j){
     if(!j.ok){ flash('could not save: '+j.output); return; }
     loadTools();
   })
   .catch(function(e){ flash(String(e)); });
}
// Row actions are delegated rather than inlined so an item id never has to be
// escaped into a JavaScript string literal.
document.getElementById('toolrows').addEventListener('click', function(ev){
  var el=ev.target.closest('[data-act]');
  if(!el) return;
  var id=el.getAttribute('data-id');
  if(el.getAttribute('data-act')==='fav'){
    annotate(id, {favorite: el.getAttribute('data-on')==='1' ? '0' : '1'});
    return;
  }
  var row=el.closest('tr'), name=row?row.querySelector('.unit').textContent.trim():id;
  var cur=el.getAttribute('data-purpose')||el.textContent.trim();
  if(cur.indexOf('— click to describe')===0) cur='';
  var next=prompt('What is "'+name+'" for?\n\n'+id, cur);
  if(next===null) return;
  annotate(id, {purpose: next});
});
function collectTools(){
  if(!confirm('Re-run the inventory collection?\n\nRuns every probe and rescans the transcript corpus for usage. Takes ~15s.')) return;
  flash('Collecting…','info');
  fetch('/api/inventory/refresh', {method:'POST', headers:{'X-Toolprint':'1'}})
   .then(function(r){ return r.json().catch(function(){ return {ok:false, output:'HTTP '+r.status}; }); })
   .then(function(j){
     if(!j.ok) flash('collection failed:\n'+j.output);
     else flash(j.output+' ✓','info');
     loadTools();
   })
   .catch(function(e){ flash(String(e)); });
}

function refresh(){
  if(currentTab==='services') loadServices();
  else if(currentTab==='log') loadLog();
  // 'tools' is deliberately absent: the inventory changes on collection, not
  // every few seconds, so polling it on the 3s live tick would be waste.
}
window.addEventListener('hashchange', function(){
  var h=location.hash.slice(1);
  if(TABS.indexOf(h)>=0 && h!==currentTab) setTab(h);
});
setTab(location.hash.slice(1) || 'services');
setInterval(refresh, 3000);
</script>
</body>
</html>`
