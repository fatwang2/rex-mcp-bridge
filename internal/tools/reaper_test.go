package tools

import (
	"bytes"
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fatwang2/rex-mcp-bridge/internal/config"
	"github.com/fatwang2/rex-mcp-bridge/internal/rex"
)

type fakeInspector struct {
	mu           sync.Mutex
	panesByHost  map[string][]rex.SessionPane
	inspectCalls map[string]int
	inspectErr   map[string]error
	reapCalls    []reapCall
	reapResult   bool
	reapErr      error
}

type reapCall struct {
	host, block, session, expect, hash string
}

func newFakeInspector() *fakeInspector {
	return &fakeInspector{
		panesByHost:  map[string][]rex.SessionPane{},
		inspectCalls: map[string]int{},
		inspectErr:   map[string]error{},
		reapResult:   true,
	}
}

func (f *fakeInspector) InspectSession(_ context.Context, host, _ string) ([]rex.SessionPane, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inspectCalls[host]++
	if err := f.inspectErr[host]; err != nil {
		return nil, err
	}
	src := f.panesByHost[host]
	out := make([]rex.SessionPane, len(src))
	copy(out, src)
	return out, nil
}

func (f *fakeInspector) ReapPane(_ context.Context, host, block, session, expect, hash string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reapCalls = append(f.reapCalls, reapCall{host, block, session, expect, hash})
	if f.reapErr != nil {
		return false, f.reapErr
	}
	if f.reapResult {
		var kept []rex.SessionPane
		for _, p := range f.panesByHost[host] {
			if p.BlockID != block {
				kept = append(kept, p)
			}
		}
		f.panesByHost[host] = kept
	}
	return f.reapResult, nil
}

func newTestBridge(cfg *config.Config, fi *fakeInspector, now *time.Time) (*Bridge, *bytes.Buffer) {
	var audit bytes.Buffer
	named := cfg.Named()
	b := &Bridge{
		Config: func() *config.Config { return named },
		Audit:  log.New(&audit, "", 0),
	}
	b.reaper.now = func() time.Time { return *now }
	b.reaper.inspector = fi
	return b, &audit
}

func TestReaperClosesIdleShellAndExitedPane(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	fi := newFakeInspector()
	fi.panesByHost["studio"] = []rex.SessionPane{
		{BlockID: "exited-1", Exited: true, ScreenHash: "h-exit"},
		{BlockID: "shell-1", IdleShell: true, Foreground: "zsh", ScreenHash: "h-shell"},
		{BlockID: "busy-1", Foreground: "node", ScreenHash: "h-busy"},
	}
	cfg := &config.Config{
		Hosts: map[string]config.Host{
			"studio": {Mode: config.ModeRun},
			"ro":     {Mode: config.ModeRead},
		},
	}
	b, audit := newTestBridge(cfg, fi, &now)
	ctx := context.Background()

	// Initial discovery sweep records all panes without closing any.
	b.sweepOnce(ctx)
	if len(fi.reapCalls) != 0 {
		t.Fatalf("reaped on initial discovery: %+v", fi.reapCalls)
	}
	if fi.inspectCalls["ro"] != 0 {
		t.Errorf("read-only host was inspected %d times", fi.inspectCalls["ro"])
	}

	// After 9 minutes: nothing reaped yet.
	now = now.Add(9 * time.Minute)
	b.sweepOnce(ctx)
	if len(fi.reapCalls) != 0 {
		t.Fatalf("reaped too early at 9m: %+v", fi.reapCalls)
	}

	// After 10 minutes: exited pane is reaped; idle shell and busy pane stay.
	now = now.Add(time.Minute)
	b.sweepOnce(ctx)
	if len(fi.reapCalls) != 1 || fi.reapCalls[0].block != "exited-1" || fi.reapCalls[0].expect != "exited" {
		t.Fatalf("at 10m reapCalls = %+v, want exited-1", fi.reapCalls)
	}
	if !strings.Contains(audit.String(), "reap host=studio pane=exited-1 reason=exited") {
		t.Errorf("audit missing exited reap: %s", audit.String())
	}

	// After 29 minutes total: idle shell still stays.
	now = now.Add(19 * time.Minute)
	b.sweepOnce(ctx)
	if len(fi.reapCalls) != 1 {
		t.Fatalf("reaped shell too early at 29m: %+v", fi.reapCalls)
	}

	// After 30 minutes total: idle shell is reaped; busy pane still stays.
	now = now.Add(time.Minute)
	b.sweepOnce(ctx)
	if len(fi.reapCalls) != 2 || fi.reapCalls[1].block != "shell-1" || fi.reapCalls[1].expect != "idle_shell" {
		t.Fatalf("at 30m reapCalls = %+v, want shell-1", fi.reapCalls)
	}

	// Even hours later, busy pane is never reaped while active.
	now = now.Add(3 * time.Hour)
	b.sweepOnce(ctx)
	if len(fi.reapCalls) != 2 {
		t.Fatalf("active pane was reaped: %+v", fi.reapCalls)
	}

	// Once the busy pane exits, it gets a fresh 10m window before reaping.
	fi.panesByHost["studio"] = []rex.SessionPane{
		{BlockID: "busy-1", Exited: true, ScreenHash: "h-busy-done"},
	}
	now = now.Add(time.Minute)
	b.sweepOnce(ctx)
	if len(fi.reapCalls) != 2 {
		t.Fatalf("reaped immediately on transition to exited: %+v", fi.reapCalls)
	}
	now = now.Add(10 * time.Minute)
	b.sweepOnce(ctx)
	if len(fi.reapCalls) != 3 || fi.reapCalls[2].block != "busy-1" {
		t.Fatalf("busy-1 not reaped 10m after exiting: %+v", fi.reapCalls)
	}
}

func TestReaperResetsTimerOnScreenChangeAndRefresh(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	fi := newFakeInspector()
	fi.panesByHost["studio"] = []rex.SessionPane{
		{BlockID: "shell-1", IdleShell: true, Foreground: "zsh", ScreenHash: "h1"},
	}
	cfg := &config.Config{Hosts: map[string]config.Host{"studio": {Mode: config.ModeRun}}}
	b, _ := newTestBridge(cfg, fi, &now)
	ctx := context.Background()

	b.touchPane("studio", "shell-1")
	now = now.Add(time.Minute)
	b.sweepOnce(ctx) // baseline observed at t=1m, lastActive still t=0

	// At t=25m, screen changes (e.g. human typed in the shell).
	now = now.Add(24 * time.Minute)
	fi.panesByHost["studio"][0].ScreenHash = "h2"
	b.sweepOnce(ctx)

	// At t=54m (29m since human typed): must NOT be reaped.
	now = now.Add(29 * time.Minute)
	b.sweepOnce(ctx)
	if len(fi.reapCalls) != 0 {
		t.Fatalf("reaped despite screen change: %+v", fi.reapCalls)
	}

	// Agent calls capture (refreshPane) at t=54m -> resets timer again.
	b.refreshPane("studio", "shell-1")
	now = now.Add(29 * time.Minute)
	b.sweepOnce(ctx)
	if len(fi.reapCalls) != 0 {
		t.Fatalf("reaped despite refreshPane: %+v", fi.reapCalls)
	}

	// 1m later (30m since refreshPane): now reaped.
	now = now.Add(time.Minute)
	b.sweepOnce(ctx)
	if len(fi.reapCalls) != 1 || fi.reapCalls[0].hash != "h2" {
		t.Fatalf("expected reap with hash h2, got %+v", fi.reapCalls)
	}
}

func TestReaperHandlesRaceWhenReapDeclined(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	fi := newFakeInspector()
	fi.reapResult = false // simulate screen changed between inspect and reap
	fi.panesByHost["studio"] = []rex.SessionPane{
		{BlockID: "shell-1", IdleShell: true, ScreenHash: "h1"},
	}
	cfg := &config.Config{Hosts: map[string]config.Host{"studio": {Mode: config.ModeRun}}}
	b, _ := newTestBridge(cfg, fi, &now)
	ctx := context.Background()

	b.sweepOnce(ctx)
	now = now.Add(30 * time.Minute)
	b.sweepOnce(ctx)
	if len(fi.reapCalls) != 1 {
		t.Fatalf("expected 1 reap attempt, got %d", len(fi.reapCalls))
	}

	// Timer was reset after declined reap, so next sweep at +1m does not retry immediately.
	fi.reapResult = true
	now = now.Add(time.Minute)
	b.sweepOnce(ctx)
	if len(fi.reapCalls) != 1 {
		t.Fatalf("retried too soon after declined reap: %+v", fi.reapCalls)
	}
}

func TestReaperStopsPollingCleanHostAndBacksOffErrors(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	fi := newFakeInspector()
	fi.inspectErr["offline"] = errors.New("connection refused")
	cfg := &config.Config{
		Hosts: map[string]config.Host{
			"clean":   {Mode: config.ModeRun},
			"offline": {Mode: config.ModeRun},
		},
	}
	b, _ := newTestBridge(cfg, fi, &now)
	ctx := context.Background()

	// Initial discovery inspects both.
	b.sweepOnce(ctx)
	if fi.inspectCalls["clean"] != 1 || fi.inspectCalls["offline"] != 1 {
		t.Fatalf("initial inspectCalls = %v", fi.inspectCalls)
	}

	// 1m later: clean host is not polled; offline host is in 5m backoff.
	now = now.Add(time.Minute)
	b.sweepOnce(ctx)
	if fi.inspectCalls["clean"] != 1 || fi.inspectCalls["offline"] != 1 {
		t.Fatalf("after 1m inspectCalls = %v, want 1 each", fi.inspectCalls)
	}

	// Marking clean dirty causes it to be inspected again.
	b.markHostDirty("clean")
	b.sweepOnce(ctx)
	if fi.inspectCalls["clean"] != 2 {
		t.Fatalf("dirty host not inspected: %v", fi.inspectCalls)
	}

	// Backoff on offline is cleared immediately when a tool touches it.
	delete(fi.inspectErr, "offline")
	b.touchPane("offline", "p1")
	b.sweepOnce(ctx)
	if fi.inspectCalls["offline"] != 2 {
		t.Fatalf("offline host not inspected after touch: %v", fi.inspectCalls)
	}
}

func TestReaperDisabledWhenTimeoutsZero(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	fi := newFakeInspector()
	fi.panesByHost["studio"] = []rex.SessionPane{
		{BlockID: "exited-1", Exited: true, ScreenHash: "h1"},
	}
	cfg := &config.Config{
		IdleTimeout:   "0s",
		ExitedTimeout: "0s",
		Hosts:         map[string]config.Host{"studio": {Mode: config.ModeRun}},
	}
	b, _ := newTestBridge(cfg, fi, &now)
	b.sweepOnce(context.Background())
	if fi.inspectCalls["studio"] != 0 {
		t.Errorf("inspected host despite timeouts disabled")
	}
}
