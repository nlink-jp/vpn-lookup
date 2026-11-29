package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nlink-jp/mcp"
	"github.com/nlink-jp/mcp/client"
	"github.com/nlink-jp/mcptool"
	mcpserve "github.com/nlink-jp/mcptool/serve"
	"github.com/nlink-jp/mcptool/tooltest"

	"github.com/nlink-jp/vpn-lookup/internal/config"
	"github.com/nlink-jp/vpn-lookup/internal/engine"
	"github.com/nlink-jp/vpn-lookup/internal/ipaddr"
	"github.com/nlink-jp/vpn-lookup/internal/ipapi"
	"github.com/nlink-jp/vpn-lookup/internal/proxycheck"
	"github.com/nlink-jp/vpn-lookup/internal/verdict"
)

func testConfig(ipapiKey, proxycheckKey string) *config.Config {
	return &config.Config{
		IPAPIKey: ipapiKey, ProxycheckKey: proxycheckKey,
		IPAPITTL: 24 * time.Hour, CacheDir: "/nonexistent/vpn-lookup-test-cache", Timeout: time.Second,
	}
}

// fakeEngine records calls and answers every address as a VPN.
type fakeEngine struct {
	calls   [][]string
	refresh []bool
	name    string
}

func (f *fakeEngine) Lookup(ips []string, noCache bool) *engine.Report {
	f.calls = append(f.calls, ips)
	f.refresh = append(f.refresh, noCache)
	rep := &engine.Report{}
	for _, ip := range ips {
		rep.Results = append(rep.Results, engine.Result{IP: ip, Verdict: verdict.VPN, SeenBy: verdict.SeenByBoth,
			Providers: engine.Providers{IPAPI: "Example" + f.name}})
	}
	return rep
}

// serve feeds newline-delimited JSON-RPC requests through the server and
// returns the decoded responses.
func serve(t *testing.T, cfg *config.Config, lines ...string) []map[string]any {
	t.Helper()
	return serveWith(t, Options{Config: cfg, Engine: &fakeEngine{}, Version: "test"}, lines...)
}

// serveWith opens the server over o with nlink-jp/mcp's client (mcptool's
// tooltest) and answers each request line in the shape a JSON-RPC response
// has: initialize, tools/list and tools/call, or a protocol error's code.
func serveWith(t *testing.T, o Options, lines ...string) []map[string]any {
	t.Helper()
	cl := tooltest.Open(t, build(o))
	var resps []map[string]any
	for _, line := range lines {
		var req struct {
			Method string `json:"method"`
			Params struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			t.Fatalf("request %s: %v", line, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		switch req.Method {
		case "initialize":
			resps = append(resps, map[string]any{"result": map[string]any{
				"serverInfo": map[string]any{"name": cl.Server().Name}, "instructions": cl.Instructions(),
			}})
		case "tools/list":
			list, err := cl.ListTools(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var tools []any
			for _, tl := range list.Tools {
				tools = append(tools, map[string]any{"name": tl.Name})
			}
			resps = append(resps, map[string]any{"result": map[string]any{"tools": tools}})
		case "tools/call":
			var args any
			if len(req.Params.Arguments) > 0 {
				args = req.Params.Arguments
			}
			res, err := cl.CallTool(ctx, req.Params.Name, args, nil)
			var pe *mcp.Error
			switch {
			case errors.As(err, &pe):
				resps = append(resps, map[string]any{"error": map[string]any{"code": float64(pe.Code), "message": pe.Message}})
			case err != nil:
				t.Fatal(err)
			default:
				var c struct{ Text string }
				if len(res.Content) > 0 {
					_ = json.Unmarshal(res.Content[0], &c)
				}
				resps = append(resps, map[string]any{"result": map[string]any{
					"content": []any{map[string]any{"type": "text", "text": c.Text}}, "isError": res.IsError,
				}})
			}
		default:
			t.Fatalf("serveWith: method %q", req.Method)
		}
		cancel()
	}
	return resps
}

func callTool(name, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, name, args)
}

// toolText extracts the text payload and isError flag of a tools/call response.
func toolText(t *testing.T, resp map[string]any) (string, bool) {
	t.Helper()
	res, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result in %v", resp)
	}
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	isErr, _ := res["isError"].(bool)
	return text, isErr
}

func TestInitializeNamesTheServer(t *testing.T) {
	resps := serve(t, testConfig("", ""), `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`)
	res := resps[0]["result"].(map[string]any)
	if res["serverInfo"].(map[string]any)["name"] != "vpn-lookup" {
		t.Fatalf("serverInfo = %v", res["serverInfo"])
	}
	if !strings.Contains(res["instructions"].(string), "get_usage") {
		t.Fatal("instructions must point at get_usage")
	}
}

func TestToolsListAdvertisesOnlyWhatAnswers(t *testing.T) {
	resps := serve(t, testConfig("", ""), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	tools := resps[0]["result"].(map[string]any)["tools"].([]any)
	var names []string
	for _, x := range tools {
		names = append(names, x.(map[string]any)["name"].(string))
	}
	if strings.Join(names, ",") != "check_ip,get_usage,cache_status" {
		t.Fatalf("tools = %v", names)
	}
}

func TestCacheStatusAnswersWithoutKeys(t *testing.T) {
	resps := serve(t, testConfig("", ""), callTool(ToolCacheStatus, `{}`))
	text, isErr := toolText(t, resps[0])
	want := `{"cache_dir":"/nonexistent/vpn-lookup-test-cache","entries":0,"ipapi_ttl_hours":24,` +
		`"proxycheck_ttl":"clean results 1 hour; anonymous results until delist_datetime, at most 15 minutes",` +
		`"quota":{"ipapi.is":"not exposed by its API"},"sources":[]}`
	if isErr || text != want {
		t.Fatalf("cache_status with no key: isErr=%v\n%s\nwant\n%s", isErr, text, want)
	}
}

func TestCacheStatusNamesEnabledSourcesAndNeverAKey(t *testing.T) {
	resps := serve(t, testConfig("ipapi-secret", "pc-secret"), callTool(ToolCacheStatus, `null`))
	text, isErr := toolText(t, resps[0])
	if isErr || !strings.Contains(text, "ipapi.is") || !strings.Contains(text, "proxycheck.io") {
		t.Fatalf("cache_status: isErr=%v %s", isErr, text)
	}
	if strings.Contains(text, "secret") {
		t.Fatalf("a key leaked into cache_status: %s", text)
	}
}

func TestGetUsageReturnsTheManual(t *testing.T) {
	resps := serve(t, testConfig("", ""), callTool(ToolGetUsage, `{}`))
	text, isErr := toolText(t, resps[0])
	if isErr || text != usageMarkdown {
		t.Fatalf("get_usage is not the manual as plain text: isErr=%v", isErr)
	}
}

// An unknown tool is the protocol module's to refuse (-32602); it never
// reaches a handler as an isError result.
func TestUnknownToolIsAProtocolError(t *testing.T) {
	resps := serve(t, testConfig("", ""), callTool("check_hash", `{"hashes":["x"]}`))
	e, _ := resps[0]["error"].(map[string]any)
	if e == nil || int(e["code"].(float64)) != -32602 {
		t.Fatalf("unknown tool: %v, want -32602", resps[0])
	}
}

func TestCheckIPAnswersThroughTheEngine(t *testing.T) {
	eng := &fakeEngine{}
	resps := serveWith(t, Options{Config: testConfig("ik", ""), Engine: eng},
		callTool(ToolCheckIP, `{"ips":["8.8.8.8","::ffff:1.1.1.1"],"refresh":true}`))
	text, isErr := toolText(t, resps[0])
	if isErr {
		t.Fatalf("unexpected error: %s", text)
	}
	if len(eng.calls) != 1 || strings.Join(eng.calls[0], ",") != "8.8.8.8,1.1.1.1" || !eng.refresh[0] {
		t.Fatalf("engine calls = %v refresh = %v; canonical addresses and refresh must reach it", eng.calls, eng.refresh)
	}
	var got struct {
		Results    []engine.Result `json:"results"`
		Provenance string          `json:"provenance"`
	}
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Results) != 2 || got.Results[0].Verdict != verdict.VPN || !strings.Contains(got.Provenance, "third-party text") {
		t.Fatalf("payload = %s", text)
	}
}

// Every refusal comes before anything is sent and names ips: the handler's
// own and ipaddr.ParseBatch's messages whole, mcptool's in its wording.
func TestCheckIPRefusesBeforeAnythingIsSent(t *testing.T) {
	parse := func(in ...string) string {
		_, err := ipaddr.ParseBatch(in, MaxPerCall)
		if err == nil {
			t.Fatalf("ParseBatch accepted %v", in)
		}
		return err.Error()
	}
	for _, c := range []struct{ args, code, msg string }{
		{`{"ips":[]}`, mcptool.CodeInvalidArguments, fmt.Sprintf("provide 'ips' (1-%d public addresses)", MaxPerCall)},
		{`{}`, mcptool.CodeMissingArgument, `missing required argument "ips"`},
		{`{"ips":null}`, mcptool.CodeMissingArgument, `missing required argument "ips"`},
		{`{"ips":["8.8.8.8","10.0.0.1"]}`, mcptool.CodeInvalidArguments, parse("8.8.8.8", "10.0.0.1")},
		{`{"ips":["example.com"]}`, mcptool.CodeInvalidArguments, parse("example.com")},
		{`{"ips":"8.8.8.8"}`, mcptool.CodeInvalidArguments, `argument "ips" must be an array`},
	} {
		eng := &fakeEngine{}
		te := toolErrOf(t, tooltest.Open(t, build(Options{Config: testConfig("ik", ""), Engine: eng})), ToolCheckIP, c.args)
		if te.Code != c.code || te.Details["argument"] != "ips" || te.Message != c.msg || len(eng.calls) != 0 {
			t.Errorf("%s: %+v calls=%v, want %s %q", c.args, te, eng.calls, c.code, c.msg)
		}
	}
}

func TestCheckIPWithoutKeysIsNoAPIKey(t *testing.T) {
	eng := &fakeEngine{}
	cfg := testConfig("", "")
	want := cfg.Ready()
	te := toolErrOf(t, tooltest.Open(t, build(Options{Config: cfg, Engine: eng})), ToolCheckIP, `{"ips":["8.8.8.8"]}`)
	if want == nil || te.Code != CodeNoAPIKey || te.Message != want.Error() || len(eng.calls) != 0 {
		t.Fatalf("%+v calls=%v, want no_api_key %v", te, eng.calls, want)
	}
}

func TestCheckIPOverTheCeilingIsRefused(t *testing.T) {
	var ips, raw []string
	for i := 1; i <= MaxPerCall+1; i++ {
		ip := fmt.Sprintf("8.8.%d.%d", i/250, i%250+1)
		ips = append(ips, fmt.Sprintf("%q", ip))
		raw = append(raw, ip)
	}
	_, want := ipaddr.ParseBatch(raw, MaxPerCall)
	te := toolErrOf(t, tooltest.Open(t, build(Options{Config: testConfig("ik", ""), Engine: &fakeEngine{}})), ToolCheckIP, `{"ips":[`+strings.Join(ips, ",")+`]}`)
	if want == nil || te.Code != mcptool.CodeInvalidArguments || te.Details["argument"] != "ips" || te.Message != want.Error() {
		t.Fatalf("%+v, want invalid_arguments naming ips: %v", te, want)
	}
}

// A result over the 128 KB ceiling loses results from its tail, named in
// omitted, instead of being cut mid-way or sent whole.
func TestCheckIPResultIsCappedAndSaysWhatWasLeftOut(t *testing.T) {
	eng := &fakeEngine{name: strings.Repeat("x", 3000)}
	var ips []string
	for i := 1; i <= MaxPerCall; i++ {
		ips = append(ips, fmt.Sprintf("%q", fmt.Sprintf("8.8.%d.%d", i/250, i%250+1)))
	}
	text, isErr := toolText(t, serveWith(t, Options{Config: testConfig("ik", ""), Engine: eng}, callTool(ToolCheckIP, `{"ips":[`+strings.Join(ips, ",")+`]}`))[0])
	if isErr {
		t.Fatalf("unexpected error: %.200s", text)
	}
	if len(text) > maxResultBytes {
		t.Fatalf("result is %d bytes, over the %d ceiling", len(text), maxResultBytes)
	}
	var got struct {
		Results []engine.Result `json:"results"`
		Omitted []string        `json:"omitted"`
	}
	if err := json.Unmarshal([]byte(text), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Results)+len(got.Omitted) != MaxPerCall || len(got.Omitted) == 0 {
		t.Fatalf("results %d + omitted %d; every address must be either answered or named", len(got.Results), len(got.Omitted))
	}
	if got.Omitted[len(got.Omitted)-1] != "8.8.0.101" {
		t.Fatalf("omitted = %v; the tail goes first, in order", got.Omitted)
	}
}

// A realistic answer (shaped like the live Mullvad result, 2026-11-07) is
// about 880 bytes, so 100 of them fit the ceiling with nothing omitted;
// omission is the backstop for pathological upstream text, not the norm.
func TestRealisticResultsFitWithoutOmission(t *testing.T) {
	f, r50, c100 := false, 50, 100
	res := engine.Result{IP: "2001:4860:4860:1234:5678:9abc:def0:1234", Verdict: verdict.VPN, SeenBy: verdict.SeenByBoth, Mobile: &f,
		Providers: engine.Providers{IPAPI: "ExampleVPN", Proxycheck: "Example"}}
	res.IPAPI = engine.SourceView[ipapi.Result]{Enabled: true, Result: &ipapi.Result{IsVPN: true, IsDatacenter: true,
		VPN: &ipapi.VPN{Service: "ExampleVPN", Type: "vpn_server", LastSeen: "2026-11-06T12:43:23.958Z"}, Datacenter: "Example Hosting SHPK",
		CompanyType: "business", CompanyName: "Example Hosting SHPK", AbuserScore: "0.0010 (Low)"}}
	res.Proxycheck = engine.SourceView[proxycheck.Result]{Enabled: true, Result: &proxycheck.Result{VPN: true, Hosting: true, Anonymous: true,
		Risk: &r50, Confidence: &c100, Operator: "Example", Services: []string{"datacenter_vpns"}, NetworkType: "Hosting",
		Provider: "Example Hosting SHPK", DelistDateTime: "2026-11-07T03:35:58Z"}}
	r := &checkIPResult{Report: &engine.Report{}, Provenance: provenance}
	for i := 0; i < MaxPerCall; i++ {
		r.Results = append(r.Results, res)
	}
	out, err := capResult(r)
	if err != nil || len(r.Omitted) != 0 || len(out) > maxResultBytes {
		t.Fatalf("realistic results were cut: omitted %d, %d bytes (%v)", len(r.Omitted), len(out), err)
	}
}

func TestCacheStatusReportsQuotaAndItsFailure(t *testing.T) {
	ok := func() (*proxycheck.Usage, error) { return &proxycheck.Usage{QueriesToday: 12, DailyLimit: 1000}, nil }
	text, _ := toolText(t, serveWith(t, Options{Config: testConfig("", "pk"), Engine: &fakeEngine{}, Quota: ok}, callTool(ToolCacheStatus, `{}`))[0])
	if !strings.Contains(text, `"queries_today":12`) || !strings.Contains(text, `"daily_limit":1000`) || !strings.Contains(text, "not exposed") {
		t.Fatalf("cache_status = %s", text)
	}
	bad := func() (*proxycheck.Usage, error) { return nil, errors.New("proxycheck.io: usage: HTTP 500") }
	text, isErr := toolText(t, serveWith(t, Options{Config: testConfig("", "pk"), Engine: &fakeEngine{}, Quota: bad}, callTool(ToolCacheStatus, `{}`))[0])
	if isErr || !strings.Contains(text, "HTTP 500") {
		t.Fatalf("a quota failure is reported inside the status, not as a tool error: isErr=%v %s", isErr, text)
	}
}

// Quotes and angle brackets are escaped a second time inside the JSON-RPC
// response; the ceiling holds for what goes over the wire.
func TestCeilingMeasuresTheEscapedText(t *testing.T) {
	eng := &fakeEngine{name: strings.Repeat(`"<>&`, 400)}
	var ips []string
	for i := 1; i <= MaxPerCall; i++ {
		ips = append(ips, fmt.Sprintf("8.8.%d.%d", i/250, i%250+1))
	}
	// Each line the server writes is measured as it passes to the client. The
	// client opens a dual-era server in the modern era, whose result carries
	// resultType and _meta as well: the larger envelope of the two.
	longest := wireLongest(t, Options{Config: testConfig("ik", ""), Engine: eng},
		ToolCheckIP, map[string]any{"ips": ips})
	if longest > maxResultBytes+1024 {
		t.Errorf("the longest line on the wire is %d bytes; the ceiling is %d", longest, maxResultBytes)
	}
	// The answer is cut near the ceiling, so its line is long: a short one
	// would mean the meter saw something else.
	if longest < maxResultBytes/2 {
		t.Errorf("the longest line is only %d bytes; the meter did not see the result", longest)
	}
}

// wireLongest opens the server with nlink-jp/mcp's client, calls one tool,
// and returns the length of the longest line the server wrote.
func wireLongest(t *testing.T, o Options, tool string, args any) int {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = mcpserve.Run(ctx, s, mcpserve.Options{Stdin: inR, Stdout: outW})
		_ = outW.Close()
		close(done)
	}()
	lines := &lineMeter{}
	kill := func() { _ = inW.Close(); _ = outR.Close() }
	conn, err := client.NewLineConn(io.TeeReader(outR, lines), inW, kill, client.LineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	opts := client.Options{Client: mcp.Implementation{Name: "test", Version: "0"}}
	octx, ocancel := context.WithTimeout(ctx, 10*time.Second)
	defer ocancel()
	cl, err := client.Open(octx, conn, opts)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := cl.CallTool(octx, tool, args, nil); err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	_ = cl.Close()
	<-done
	return lines.longest
}

// lineMeter records the longest newline-terminated line written through it.
type lineMeter struct{ cur, longest int }

func (m *lineMeter) Write(p []byte) (int, error) {
	for _, b := range p {
		if b == '\n' {
			m.longest = max(m.longest, m.cur)
			m.cur = 0
			continue
		}
		m.cur++
	}
	return len(p), nil
}

// The client that opens the server receives the instructions — the hint that
// points it at get_usage — whichever era it opens in.
func TestOpeningCarriesTheInstructions(t *testing.T) {
	cl := tooltest.Open(t, build(Options{Config: testConfig("", ""), Engine: &fakeEngine{}, Version: "test"}))
	if got := cl.Instructions(); got != Instructions {
		t.Errorf("instructions = %q, want the package's Instructions", got)
	}
}

type brokenStdin struct{}

func (brokenStdin) Read([]byte) (int, error) { return 0, errors.New("broken stdin") }

// The protocol layer's diagnostics go to Options.Log — the mcp subcommand
// passes its stderr — not to os.Stderr behind the caller's back.
func TestDiagnosticsGoToTheGivenLog(t *testing.T) {
	var log bytes.Buffer
	s, err := New(Options{Config: testConfig("", ""), Engine: &fakeEngine{}, Version: "test", Log: &log})
	if err != nil {
		t.Fatal(err)
	}
	_ = mcpserve.Run(context.Background(), s, mcpserve.Options{Stdin: brokenStdin{}, Stdout: io.Discard})
	if !strings.Contains(log.String(), "reading stdin failed") {
		t.Fatalf("log = %q, want the protocol layer's warning", log.String())
	}
}

// onLine writes what mcptool writes: HTML characters kept, one line.
func TestOnLineKeepsHTMLCharacters(t *testing.T) {
	b, err := onLine("<a&b>")
	if err != nil || string(b) != `"<a&b>"` {
		t.Fatalf("onLine = %s, %v", b, err)
	}
}

// The cap is measured on the text as sent: escaped a second time, but with
// HTML characters kept. A result full of & that json.Marshal would count six
// times over fits, and keeps every address; a result full of quotes whose
// inner JSON fits but whose escaped text does not, is cut.
func TestTheCapMeasuresWhatIsSent(t *testing.T) {
	mk := func(name string) *checkIPResult {
		r := &checkIPResult{Report: &engine.Report{}, Provenance: provenance}
		for i := 0; i < MaxPerCall; i++ {
			r.Results = append(r.Results, engine.Result{IP: fmt.Sprintf("8.8.0.%d", i+1), Verdict: verdict.VPN,
				Providers: engine.Providers{IPAPI: name}})
		}
		return r
	}
	amp := mk(strings.Repeat("&", 1100))
	if b, _ := json.Marshal(amp); len(b) <= maxResultBytes {
		t.Fatalf("setup: json.Marshal size %d does not cross %d", len(b), maxResultBytes)
	}
	text, err := capResult(amp)
	if err != nil || len(amp.Omitted) != 0 {
		t.Errorf("a result that fits as sent lost %d addresses (%v)", len(amp.Omitted), err)
	}
	if wire, _ := onLine(text); len(wire) > maxResultBytes {
		t.Errorf("wire %d over %d", len(wire), maxResultBytes)
	}
	quotes := mk(strings.Repeat(`"`, 400))
	if inner, _ := onLine(quotes); len(inner) > maxResultBytes {
		t.Fatalf("setup: the inner JSON %d already crosses %d", len(inner), maxResultBytes)
	}
	text, err = capResult(quotes)
	if err != nil || len(quotes.Omitted) == 0 {
		t.Errorf("a result whose escaped text crosses the cap was not cut (%v)", err)
	}
	if wire, _ := onLine(text); len(wire) > maxResultBytes {
		t.Errorf("wire %d over %d", len(wire), maxResultBytes)
	}
}

// The server names itself and its version to the client that opens it.
func TestOpeningNamesTheVersion(t *testing.T) {
	cl := tooltest.Open(t, build(Options{Config: testConfig("", ""), Engine: &fakeEngine{}, Version: "1.2.3"}))
	if got := cl.Server(); got.Name != "vpn-lookup" || got.Version != "1.2.3" {
		t.Errorf("server = %+v", got)
	}
}

// Addresses are checked before the keys: a call that could not be sent with
// a key is refused for its addresses, not for the missing key.
func TestAddressesAreCheckedBeforeTheKey(t *testing.T) {
	_, want := ipaddr.ParseBatch([]string{"10.0.0.1"}, MaxPerCall)
	te := toolErrOf(t, tooltest.Open(t, build(Options{Config: testConfig("", ""), Engine: &fakeEngine{}})), ToolCheckIP, `{"ips":["10.0.0.1"]}`)
	if want == nil || te.Code != mcptool.CodeInvalidArguments || te.Message != want.Error() {
		t.Errorf("a private address without keys: %+v, want invalid_arguments %v", te, want)
	}
}
