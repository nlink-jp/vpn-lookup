package mcp

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/nlink-jp/mcp/client"
	"github.com/nlink-jp/mcptool"
	"github.com/nlink-jp/mcptool/tooltest"
)

// build returns a function that serves o, for mcptool's tooltest (a server is
// served once, so each open builds a fresh one over the same options).
func build(o Options) tooltest.NewServer {
	return func(t testing.TB) *mcptool.Server {
		t.Helper()
		s, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
}

// toolErrOf calls a tool that must fail and reads its structured error.
func toolErrOf(t *testing.T, cl *client.Client, tool, args string) *mcptool.Error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := cl.CallTool(ctx, tool, json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	te, ok := tooltest.ToolError(res)
	if !ok {
		t.Fatalf("%s: not a structured tool error: %+v", tool, res)
	}
	return te
}

// ADR-030 §7: the server against the three probe clients.
func TestAgainstTheProbeClients(t *testing.T) {
	tooltest.ProbeMatrix(t, build(Options{Config: testConfig("", ""), Engine: &fakeEngine{}, Version: "test"}))
}

// ADR-021 §10: no tool returns a path that needs work_dir, and no schema or
// description holds a retired spelling. (Closed schemas are checked when the
// tools are registered.)
func TestTheSchemaContract(t *testing.T) {
	s, err := New(Options{Config: testConfig("", ""), Engine: &fakeEngine{}, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	tooltest.SchemaContract(t, s, tooltest.Contract{})
	if len(s.Tools()) != len(toolsList()) {
		t.Errorf("registered %d tools of %d", len(s.Tools()), len(toolsList()))
	}
}
