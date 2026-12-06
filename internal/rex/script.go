package rex

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"time"
)

// Each operation that needs several calls to a server runs as one Lua script
// on a worker's open connection; see worker.go.

//go:embed lua/*.lua
var scripts embed.FS

// Script runs lua/NAME.lua on host with args and decodes the value it
// returns into out. readOnly scripts are retried on a fresh connection.
func (c *Client) Script(ctx context.Context, host, name string, args, out any, readOnly bool) error {
	res, err := c.call(ctx, host, name, args, readOnly)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(res, out); err != nil {
		return fmt.Errorf("decoding %s.lua result: %w", name, err)
	}
	return nil
}

// list decodes a JSON array that Lua may have encoded as {} when empty.
type list[T any] []T

func (l *list[T]) UnmarshalJSON(b []byte) error {
	if string(bytes.TrimSpace(b)) == "{}" {
		*l = nil
		return nil
	}
	return json.Unmarshal(b, (*[]T)(l))
}

// Panes lists every block in every session on host.
func (c *Client) Panes(ctx context.Context, host string) ([]Pane, error) {
	var out struct {
		Panes list[Pane] `json:"panes"`
	}
	if err := c.Script(ctx, host, "panes", map[string]any{}, &out, true); err != nil {
		return nil, err
	}
	return out.Panes, nil
}

// Capture returns the screen and scrollback of a block as plain text.
func (c *Client) Capture(ctx context.Context, host, block string) (string, error) {
	var out struct {
		Text string `json:"text"`
	}
	err := c.Script(ctx, host, "capture", map[string]any{"block": block}, &out, true)
	return out.Text, err
}

// Result is what a command left behind.
type Result struct {
	Block    string `json:"block"`
	Exited   bool   `json:"exited"`
	ExitCode *int   `json:"exit_code"`
	Output   string `json:"output"`
	// Closed is true when RunInWindow closed the window after the command
	// finished.
	Closed bool `json:"closed"`
}

// RunInWindow runs argv in a new window of session, which is created when
// missing, and waits up to timeout for it to exit. If it exits in time, the
// window is closed, unless keepOpen; otherwise the window stays open.
func (c *Client) RunInWindow(ctx context.Context, host, session, label, cwd string, argv []string, timeout time.Duration, keepOpen bool) (*Result, error) {
	var r Result
	args := map[string]any{"session": session, "label": label, "argv": argv, "timeout": int(timeout.Seconds()), "keep_open": keepOpen}
	if cwd != "" {
		args["cwd"] = cwd
	}
	err := c.Script(ctx, host, "run", args, &r, false)
	return &r, err
}

// RunInShell types command into the shell in block, which must be at its
// prompt, and waits up to timeout for it to finish. Unless allowAny, the
// block must be in session agentSession. id must be unique and
// alphanumeric; it marks where the output starts and ends.
func (c *Client) RunInShell(ctx context.Context, host, block, command, id, agentSession string, allowAny bool, timeout time.Duration) (*Result, error) {
	var r Result
	err := c.Script(ctx, host, "shell", map[string]any{
		"block": block, "command": command, "id": id, "agent_session": agentSession,
		"allow_any": allowAny, "timeout": int(timeout.Seconds()),
	}, &r, false)
	return &r, err
}

// Shell is a newly opened shell.
type Shell struct {
	Block string `json:"block"`
	Shell string `json:"shell"`
	Ready bool   `json:"ready"`
}

// OpenShell opens an interactive shell in a new window of session.
func (c *Client) OpenShell(ctx context.Context, host, session, label, cwd string) (*Shell, error) {
	var s Shell
	args := map[string]any{"session": session, "label": label}
	if cwd != "" {
		args["cwd"] = cwd
	}
	err := c.Script(ctx, host, "open_shell", args, &s, false)
	return &s, err
}

// ClosePane closes block, which must be in session agentSession, and ends
// the program running in it. Its window closes with its last pane.
func (c *Client) ClosePane(ctx context.Context, host, block, agentSession string) error {
	var out struct{}
	return c.Script(ctx, host, "close", map[string]any{"block": block, "agent_session": agentSession}, &out, false)
}

// Interrupted is a terminal after Ctrl-C.
type Interrupted struct {
	Block      string `json:"block"`
	Exited     bool   `json:"exited"`
	ExitCode   *int   `json:"exit_code"`
	Foreground string `json:"foreground"`
	Output     string `json:"output"`
}

// Interrupt presses Ctrl-C in block and waits a moment for the program in
// the foreground to stop. Unless allowAny, the block must be in session
// agentSession.
func (c *Client) Interrupt(ctx context.Context, host, block, agentSession string, allowAny bool) (*Interrupted, error) {
	var r Interrupted
	err := c.Script(ctx, host, "interrupt", map[string]any{
		"block": block, "agent_session": agentSession, "allow_any": allowAny,
	}, &r, false)
	return &r, err
}

// SessionPane describes a terminal pane in the agents' session for cleanup.
type SessionPane struct {
	BlockID     string `json:"block_id"`
	WindowLabel string `json:"window_label,omitempty"`
	Exited      bool   `json:"exited"`
	IdleShell   bool   `json:"idle_shell"`
	Foreground  string `json:"foreground,omitempty"`
	ScreenHash  string `json:"screen_hash"`
}

// InspectSession returns the terminal panes currently in session on host
// without creating the session if it does not exist.
func (c *Client) InspectSession(ctx context.Context, host, session string) ([]SessionPane, error) {
	var out struct {
		Panes list[SessionPane] `json:"panes"`
	}
	if err := c.Script(ctx, host, "inspect_session", map[string]any{"session": session}, &out, true); err != nil {
		return nil, err
	}
	return out.Panes, nil
}

// ReapPane closes block in agentSession only if its state (expect: "exited"
// or "idle_shell") and screenHash still match. It reports whether the pane
// was closed.
func (c *Client) ReapPane(ctx context.Context, host, block, agentSession, expect, screenHash string) (bool, error) {
	var out struct {
		Closed bool `json:"closed"`
	}
	err := c.Script(ctx, host, "reap_pane", map[string]any{
		"block": block, "agent_session": agentSession, "expect": expect, "screen_hash": screenHash,
	}, &out, false)
	return out.Closed, err
}
