// Package config loads which Rex hosts the bridge exposes and what agents
// may do on each.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/fatwang2/rex-mcp-bridge/internal/rex"
)

// Mode is what agents may do on a host. Each mode includes the ones before
// it.
type Mode string

const (
	// ModeRead lets agents list panes and read their contents.
	ModeRead Mode = "read"
	// ModeRun also lets agents run commands in new panes.
	ModeRun Mode = "run"
	// ModeInteractive also lets agents type into existing panes.
	ModeInteractive Mode = "interactive"
)

var modeRank = map[Mode]int{ModeRead: 1, ModeRun: 2, ModeInteractive: 3}

// Allows reports whether m includes want.
func (m Mode) Allows(want Mode) bool {
	return modeRank[m] >= modeRank[want]
}

// Host is the policy for one Rex host.
type Host struct {
	Mode Mode `json:"mode"`
}

// DefaultSession is the label of the Rex session agents open windows in
// when the configuration names none.
const DefaultSession = "mcp"

const (
	// DefaultIdleTimeout is how long an idle interactive shell in the
	// agents' session may sit unused before the bridge closes it.
	DefaultIdleTimeout = 30 * time.Minute
	// DefaultExitedTimeout is how long a pane in the agents' session whose
	// program has exited may stay open before the bridge closes it.
	DefaultExitedTimeout = 10 * time.Minute
)

// Config is the bridge configuration.
type Config struct {
	// Session is the label of the Rex session, on every host, where agents
	// open windows and shells. Default "mcp".
	Session string `json:"session,omitempty"`
	// IdleTimeout is how long an idle shell in the agents' session may sit
	// unused before the bridge closes it (Go duration string, e.g. "30m").
	// Empty uses DefaultIdleTimeout; "0" or "0s" disables closing idle shells.
	IdleTimeout string `json:"idle_timeout,omitempty"`
	// ExitedTimeout is how long an exited pane in the agents' session may
	// stay open before the bridge closes it (Go duration string, e.g. "10m").
	// Empty uses DefaultExitedTimeout; "0" or "0s" disables closing exited panes.
	ExitedTimeout string `json:"exited_timeout,omitempty"`
	// Hosts maps a host label from "rex hosts", or "local" for this
	// machine's server, to its policy. Hosts that are not listed are not
	// exposed.
	Hosts map[string]Host `json:"hosts"`
	// LocalName is the name agents and the approval page show for this
	// machine. Default: its host name.
	LocalName string `json:"local_name,omitempty"`

	// local is what "local" was renamed to by Named.
	local string
}

// Default exposes only this machine's Rex server, read only.
func Default() *Config {
	return &Config{Hosts: map[string]Host{rex.LocalHost: {Mode: ModeRead}}}
}

// DefaultPath is where the configuration lives when no path is given.
func DefaultPath() (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "rex-mcp-bridge", "config.json"), nil
}

// Load reads the configuration at path. A missing file yields Default.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// AgentSession returns the label of the agents' session.
func (c *Config) AgentSession() string {
	if c.Session == "" {
		return DefaultSession
	}
	return c.Session
}

// IdlePaneTimeout returns how long an idle shell in the agents' session may
// sit unused before the bridge closes it. Zero disables it.
func (c *Config) IdlePaneTimeout() time.Duration {
	return parseTimeout(c.IdleTimeout, DefaultIdleTimeout)
}

// ExitedPaneTimeout returns how long an exited pane in the agents' session may
// stay open before the bridge closes it. Zero disables it.
func (c *Config) ExitedPaneTimeout() time.Duration {
	return parseTimeout(c.ExitedTimeout, DefaultExitedTimeout)
}

func parseTimeout(raw string, fallback time.Duration) time.Duration {
	if raw == "" {
		return fallback
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return fallback
	}
	return d
}

// Validate checks that every host has a known mode and timeouts are valid.
func (c *Config) Validate() error {
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"idle_timeout", c.IdleTimeout},
		{"exited_timeout", c.ExitedTimeout},
	} {
		if tc.raw == "" {
			continue
		}
		d, err := time.ParseDuration(tc.raw)
		if err != nil {
			return fmt.Errorf("%s: %w", tc.name, err)
		}
		if d < 0 {
			return fmt.Errorf("%s: must not be negative", tc.name)
		}
	}
	for name, h := range c.Hosts {
		if name == "" {
			return errors.New("hosts: empty host name")
		}
		if _, ok := modeRank[h.Mode]; !ok {
			return fmt.Errorf("hosts.%s: mode must be read, run, or interactive, not %q", name, h.Mode)
		}
	}
	return nil
}

// Check returns an error unless host is exposed with at least mode want.
func (c *Config) Check(host string, want Mode) error {
	h, ok := c.Hosts[host]
	if !ok {
		return fmt.Errorf("host %q is not exposed by this bridge; call list_hosts for the hosts you can use", host)
	}
	if !h.Mode.Allows(want) {
		return fmt.Errorf("host %q allows %s access, and this needs %s", host, h.Mode, want)
	}
	return nil
}

// MaxMode returns the broadest mode of any host.
func (c *Config) MaxMode() Mode {
	var max Mode
	for _, h := range c.Hosts {
		if modeRank[h.Mode] > modeRank[max] {
			max = h.Mode
		}
	}
	return max
}

// Modes returns the modes up to and including max, narrowest first.
func Modes(max Mode) []Mode {
	var modes []Mode
	for _, m := range []Mode{ModeRead, ModeRun, ModeInteractive} {
		if max.Allows(m) {
			modes = append(modes, m)
		}
	}
	return modes
}

// Names returns the exposed host names, sorted.
func (c *Config) Names() []string {
	names := make([]string, 0, len(c.Hosts))
	for name := range c.Hosts {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
