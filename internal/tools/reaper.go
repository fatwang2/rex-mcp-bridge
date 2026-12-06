package tools

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/fatwang2/rex-mcp-bridge/internal/config"
	"github.com/fatwang2/rex-mcp-bridge/internal/rex"
)

const (
	defaultSweepInterval = time.Minute
	minSweepInterval     = 5 * time.Second
	hostInspectTimeout   = 20 * time.Second
	minErrorBackoff      = 5 * time.Minute
	maxErrorBackoff      = 30 * time.Minute
)

type paneInspector interface {
	InspectSession(ctx context.Context, host, session string) ([]rex.SessionPane, error)
	ReapPane(ctx context.Context, host, block, agentSession, expect, screenHash string) (bool, error)
}

type paneState int

const (
	stateUnknown paneState = iota
	stateActive
	stateIdleShell
	stateExited
)

type paneKey struct {
	host  string
	block string
}

type trackedPane struct {
	lastActive time.Time
	screenHash string
	state      paneState
}

type hostBackoff struct {
	until   time.Time
	backoff time.Duration
}

type reaperState struct {
	mu         sync.Mutex
	panes      map[paneKey]*trackedPane
	dirty      map[string]bool
	backoffs   map[string]*hostBackoff
	discovered bool
	now        func() time.Time
	inspector  paneInspector
}

func (r *reaperState) initLocked() {
	if r.panes == nil {
		r.panes = map[paneKey]*trackedPane{}
		r.dirty = map[string]bool{}
		r.backoffs = map[string]*hostBackoff{}
	}
}

func (r *reaperState) nowTime() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r *reaperState) getInspector(rc *rex.Client) paneInspector {
	if r.inspector != nil {
		return r.inspector
	}
	return rc
}

// markHostDirty tells the reaper that host may have open panes in the agents'
// session and clears any connection error backoff for it.
func (b *Bridge) markHostDirty(host string) {
	b.reaper.mu.Lock()
	defer b.reaper.mu.Unlock()
	b.reaper.initLocked()
	b.reaper.dirty[host] = true
	delete(b.reaper.backoffs, host)
}

// touchPane records activity on an agent-session pane and marks its host dirty.
func (b *Bridge) touchPane(host, block string) {
	if block == "" {
		return
	}
	b.reaper.mu.Lock()
	defer b.reaper.mu.Unlock()
	b.reaper.initLocked()
	now := b.reaper.nowTime()
	k := paneKey{host: host, block: block}
	if e, ok := b.reaper.panes[k]; ok {
		e.lastActive = now
	} else {
		b.reaper.panes[k] = &trackedPane{lastActive: now, state: stateUnknown}
	}
	b.reaper.dirty[host] = true
	delete(b.reaper.backoffs, host)
}

// refreshPane bumps lastActive for a pane only if it is already tracked.
func (b *Bridge) refreshPane(host, block string) {
	if block == "" {
		return
	}
	b.reaper.mu.Lock()
	defer b.reaper.mu.Unlock()
	if e, ok := b.reaper.panes[paneKey{host: host, block: block}]; ok {
		e.lastActive = b.reaper.nowTime()
	}
}

// forgetPane stops tracking a pane that has been closed.
func (b *Bridge) forgetPane(host, block string) {
	if block == "" {
		return
	}
	b.reaper.mu.Lock()
	defer b.reaper.mu.Unlock()
	delete(b.reaper.panes, paneKey{host: host, block: block})
}

func sweepInterval(cfg *config.Config) time.Duration {
	idle := cfg.IdlePaneTimeout()
	exited := cfg.ExitedPaneTimeout()
	var minT time.Duration
	for _, d := range []time.Duration{idle, exited} {
		if d > 0 && (minT == 0 || d < minT) {
			minT = d
		}
	}
	if minT == 0 {
		return defaultSweepInterval
	}
	d := minT / 2
	if d < minSweepInterval {
		return minSweepInterval
	}
	if d > defaultSweepInterval {
		return defaultSweepInterval
	}
	return d
}

// RunReaper periodically inspects the agents' session on configured hosts and
// closes exited panes and idle shells once their configured timeout expires.
// It returns when ctx is cancelled.
func (b *Bridge) RunReaper(ctx context.Context) {
	b.sweepOnce(ctx)
	timer := time.NewTimer(sweepInterval(b.Config()))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			b.sweepOnce(ctx)
			timer.Reset(sweepInterval(b.Config()))
		}
	}
}

func (b *Bridge) sweepOnce(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	cfg := b.Config()
	idleTimeout := cfg.IdlePaneTimeout()
	exitedTimeout := cfg.ExitedPaneTimeout()
	if idleTimeout == 0 && exitedTimeout == 0 {
		return
	}
	session := cfg.AgentSession()

	b.reaper.mu.Lock()
	b.reaper.initLocked()
	now := b.reaper.nowTime()
	initial := !b.reaper.discovered
	b.reaper.discovered = true

	hasTracked := map[string]bool{}
	for k := range b.reaper.panes {
		hasTracked[k.host] = true
	}

	var hosts []string
	for _, name := range cfg.Names() {
		if !cfg.Hosts[name].Mode.Allows(config.ModeRun) {
			continue
		}
		if !initial && !b.reaper.dirty[name] && !hasTracked[name] {
			continue
		}
		if bo := b.reaper.backoffs[name]; bo != nil && now.Before(bo.until) {
			continue
		}
		hosts = append(hosts, name)
	}
	b.reaper.mu.Unlock()

	var wg sync.WaitGroup
	for _, host := range hosts {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			b.sweepHost(ctx, cfg, host, session, idleTimeout, exitedTimeout)
		}(host)
	}
	wg.Wait()
}

func (b *Bridge) sweepHost(ctx context.Context, cfg *config.Config, host, session string, idleTimeout, exitedTimeout time.Duration) {
	inspector := b.reaper.getInspector(b.Rex)
	if inspector == nil {
		return
	}
	rexHost := cfg.RexHost(host)
	hctx, cancel := context.WithTimeout(ctx, hostInspectTimeout)
	defer cancel()

	panes, err := inspector.InspectSession(hctx, rexHost, session)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		b.recordHostError(host, err)
		return
	}

	type reapCandidate struct {
		block      string
		expect     string
		screenHash string
		lastActive time.Time
		idle       time.Duration
	}

	b.reaper.mu.Lock()
	b.reaper.initLocked()
	delete(b.reaper.backoffs, host)
	now := b.reaper.nowTime()

	seen := make(map[string]bool, len(panes))
	for _, p := range panes {
		seen[p.BlockID] = true
	}
	for k := range b.reaper.panes {
		if k.host == host && !seen[k.block] {
			delete(b.reaper.panes, k)
		}
	}
	if len(panes) == 0 {
		delete(b.reaper.dirty, host)
		b.reaper.mu.Unlock()
		return
	}

	var toReap []reapCandidate
	for _, p := range panes {
		curState := stateActive
		switch {
		case p.Exited:
			curState = stateExited
		case p.IdleShell:
			curState = stateIdleShell
		}

		k := paneKey{host: host, block: p.BlockID}
		e, exists := b.reaper.panes[k]
		if !exists {
			b.reaper.panes[k] = &trackedPane{
				lastActive: now,
				screenHash: p.ScreenHash,
				state:      curState,
			}
			continue
		}
		if curState == stateActive {
			e.lastActive = now
			e.screenHash = p.ScreenHash
			e.state = stateActive
			continue
		}
		if e.state == stateUnknown {
			// First observation after a tool touched this pane: record its
			// baseline screen hash and state while keeping lastActive.
			e.state = curState
			e.screenHash = p.ScreenHash
			continue
		}
		if e.state != curState || e.screenHash != p.ScreenHash {
			// State transitioned (e.g. active -> exited/idle) or the screen
			// changed (e.g. human interaction); restart the idle timer.
			e.lastActive = now
			e.screenHash = p.ScreenHash
			e.state = curState
			continue
		}

		var limit time.Duration
		var expect string
		switch curState {
		case stateExited:
			limit, expect = exitedTimeout, "exited"
		case stateIdleShell:
			limit, expect = idleTimeout, "idle_shell"
		}
		if limit > 0 {
			if idle := now.Sub(e.lastActive); idle >= limit {
				toReap = append(toReap, reapCandidate{
					block:      p.BlockID,
					expect:     expect,
					screenHash: p.ScreenHash,
					lastActive: e.lastActive,
					idle:       idle,
				})
			}
		}
	}
	b.reaper.mu.Unlock()

	for _, c := range toReap {
		if ctx.Err() != nil {
			return
		}
		// Re-check that no MCP tool touched the pane while we inspected it.
		b.reaper.mu.Lock()
		e, ok := b.reaper.panes[paneKey{host: host, block: c.block}]
		stillIdle := ok && e.lastActive.Equal(c.lastActive)
		b.reaper.mu.Unlock()
		if !stillIdle {
			continue
		}

		closed, err := inspector.ReapPane(hctx, rexHost, c.block, session, c.expect, c.screenHash)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("reaper: closing %s pane %s: %v", host, c.block, err)
			}
			continue
		}
		b.reaper.mu.Lock()
		k := paneKey{host: host, block: c.block}
		if closed {
			delete(b.reaper.panes, k)
		} else if e, ok := b.reaper.panes[k]; ok {
			// The pane changed between inspect and reap; reset its baseline.
			e.lastActive = b.reaper.nowTime()
			e.screenHash = ""
			e.state = stateUnknown
		}
		b.reaper.mu.Unlock()

		if closed && b.Audit != nil {
			b.Audit.Printf("reap host=%s pane=%s reason=%s idle=%s", host, c.block, c.expect, c.idle.Round(time.Second))
		}
	}
}

func (b *Bridge) recordHostError(host string, err error) {
	b.reaper.mu.Lock()
	defer b.reaper.mu.Unlock()
	b.reaper.initLocked()
	now := b.reaper.nowTime()
	bo := b.reaper.backoffs[host]
	if bo == nil {
		log.Printf("reaper: %s: %v", host, err)
		b.reaper.backoffs[host] = &hostBackoff{until: now.Add(minErrorBackoff), backoff: minErrorBackoff}
		return
	}
	bo.backoff = min(bo.backoff*2, maxErrorBackoff)
	bo.until = now.Add(bo.backoff)
}
