package mcp

import (
	"testing"

	"github.com/nlink-jp/mcptool"
	"github.com/nlink-jp/mcptool/tooltest"
)

// TestUnknownArgumentIsRefusedByName is the enforcing half of org ADR-021 §4:
// additionalProperties:false only tells a client what is allowed, and a client
// that does not check the schema sends the typo anyway. Every tool must refuse
// it, naming the offending argument; another case is another name.
func TestUnknownArgumentIsRefusedByName(t *testing.T) {
	for _, tc := range []struct{ tool, args, field string }{
		{ToolCheckIP, `{"ips":["8.8.8.8"],"refesh":true}`, "refesh"},
		{ToolCheckIP, `{"ip":"8.8.8.8"}`, "ip"},
		{ToolCheckIP, `{"IPS":["8.8.8.8"]}`, "IPS"},
		{ToolCheckIP, `{"ips":["8.8.8.8"],"Refresh":true}`, "Refresh"},
		{ToolCacheStatus, `{"verbose":true}`, "verbose"},
		{ToolGetUsage, `{"topic":"verdicts"}`, "topic"},
	} {
		t.Run(tc.tool+"/"+tc.field, func(t *testing.T) {
			eng := &fakeEngine{}
			te := toolErrOf(t, tooltest.Open(t, build(Options{Config: testConfig("ik", ""), Engine: eng})), tc.tool, tc.args)
			if te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != tc.field ||
				te.Message != `unknown argument "`+tc.field+`"` || len(eng.calls) != 0 {
				t.Fatalf("got %+v; want invalid_arguments naming %q", te, tc.field)
			}
		})
	}
}

// A wrong-typed argument is refused, naming it, not read as "no arguments".
func TestMalformedArgumentsAreRefused(t *testing.T) {
	for _, c := range []struct{ args, field, msg string }{
		{`{"ips":"8.8.8.8"}`, "ips", `argument "ips" must be an array`},
		{`{"ips":[1]}`, "ips", `argument "ips": 0 must be a string`},
		{`{"ips":["8.8.8.8"],"refresh":"yes"}`, "refresh", `argument "refresh" must be a boolean`},
	} {
		te := toolErrOf(t, tooltest.Open(t, build(Options{Config: testConfig("ik", ""), Engine: &fakeEngine{}})), ToolCheckIP, c.args)
		if te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != c.field || te.Message != c.msg {
			t.Errorf("%s: %+v, want %q", c.args, te, c.msg)
		}
	}
}

// The module answers arguments that are not an object with -32602; they no
// longer reach the tool.
func TestNonObjectArgumentsAreAProtocolError(t *testing.T) {
	resps := serve(t, testConfig("", ""), callTool(ToolCacheStatus, `[1,2]`))
	e, _ := resps[0]["error"].(map[string]any)
	if e == nil || int(e["code"].(float64)) != -32602 {
		t.Errorf("array arguments: %v, want -32602", resps[0])
	}
}
