package rex

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestListAcceptsEmptyObject(t *testing.T) {
	// Lua encodes an empty table as {}.
	for _, in := range []string{`{"panes":{}}`, `{"panes":[]}`, `{"panes":[{"block_id":"block:1"}]}`} {
		var out struct {
			Panes list[Pane] `json:"panes"`
		}
		if err := json.Unmarshal([]byte(in), &out); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
}

func TestWorkerSourceIncludesReaperScripts(t *testing.T) {
	src, err := workerSource()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`handlers["inspect_session"]`,
		`handlers["reap_pane"]`,
		`local function screen_hash`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("workerSource missing %q", want)
		}
	}
}
