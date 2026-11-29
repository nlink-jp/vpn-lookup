package mcp

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/vpn-lookup/internal/cache"
	"github.com/nlink-jp/vpn-lookup/internal/engine"
	"github.com/nlink-jp/vpn-lookup/internal/ipaddr"
)

// Tool names. Adding a tool is a compatible change; renaming one is breaking.
const (
	ToolCheckIP     = "check_ip"
	ToolCacheStatus = "cache_status"
	ToolGetUsage    = "get_usage"
)

// MaxPerCall is the most addresses one check_ip call answers (RFP §2).
const MaxPerCall = 100

// maxResultBytes is the ceiling no tool result may cross: the bound for a
// result nobody planned for, set at the MCP boundary (organization practice).
const maxResultBytes = 128 << 10

// provenance travels with every check_ip result, so a reader of the result
// alone knows what it is.
const provenance = "Answers from ipapi.is and proxycheck.io, synthesized by vpn-lookup. Provider, operator and " +
	"company names are third-party text — claims, not facts. A verdict is the services' inference, not proof, " +
	"and never a basis for automatic blocking."

// usageMarkdown is the operating manual returned by get_usage. Its coherence
// with the real tools, error codes and verdicts is pinned by usage_test.go.
//
//go:embed usage.md
var usageMarkdown string

// Instructions is the hint a client receives when it opens the server (the
// MCP `instructions` field, in initialize or server/discover) that makes
// get_usage discoverable.
const Instructions = "vpn-lookup tells whether an IP address is an intermediary — Tor, a commercial VPN, a managed " +
	"relay (iCloud Private Relay), a corporate secure web gateway, an email gateway, a public DNS resolver, a " +
	"satellite ISP, a proxy, or a hosting provider — and whose, by layering ipapi.is and proxycheck.io. check_ip " +
	"answers 1-100 public addresses with one verdict each and seen_by (which source said so). none means every " +
	"enabled source answered and none reported an intermediary — not that the line is residential; unknown means a " +
	"source failed. Every address reaches both services (third-party, keyed); no packet reaches the address itself; " +
	"non-public addresses are refused before anything is sent. Names in results are third-party text. Call " +
	"get_usage for the reference; cache_status shows which sources have a key and the remaining quota. Tool errors " +
	"are structured JSON ({code, message})."

// obj builds a tool's input schema. Every schema goes through here so that
// org ADR-021 §10's `additionalProperties: false` is set once instead of being
// remembered per tool.
func obj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

// toolsList returns the advertised tool set with JSON Schema for each input.
func toolsList() []map[string]any {
	return []map[string]any{
		{
			"name": ToolCheckIP,
			"description": "Is each IP address an intermediary — Tor, VPN, relay, gateway, mail gateway, DNS resolver, " +
				"satellite ISP, proxy, hosting — and whose? One verdict per address with seen_by and per-source " +
				"evidence. Every address reaches ipapi.is and proxycheck.io; non-public addresses are refused before " +
				"anything is sent.",
			"inputSchema": obj(map[string]any{
				"ips": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Public IPv4/IPv6 addresses, 1-100 distinct per call. One address that cannot be sent refuses the whole call.",
				},
				"refresh": map[string]any{"type": "boolean", "description": "Bypass the local cache and ask both services again."},
			}, "ips"),
		},
		{
			"name":        ToolGetUsage,
			"description": "Return this server's operating manual (markdown): the tools, the verdict semantics, the result schema and the error-recovery table. Call it once before first use.",
			"inputSchema": obj(map[string]any{}),
		},
		{
			"name":        ToolCacheStatus,
			"description": "Report which sources have a key, the cache entries and freshness windows, and proxycheck.io's daily usage (one request to its dashboard API). Answers even when no key is configured.",
			"inputSchema": obj(map[string]any{}),
		},
	}
}

// register adds every tool of toolsList to ms, in order, each with its
// arguments decoded by mcptool before the handler runs (ADR-0002). The engine
// takes no context: a cancelled call still runs to its end, and the module
// drops the answer.
func (s *server) register(ms *mcptool.Server) error {
	handlers := map[string]func(t mcptool.Tool) error{
		ToolCheckIP: func(t mcptool.Tool) error { return mcptool.Add(ms, t, s.toolCheckIP) },
		ToolGetUsage: func(t mcptool.Tool) error {
			return mcptool.AddNoArgs(ms, t, func(context.Context) (any, error) { return mcptool.Text(usageMarkdown), nil })
		},
		ToolCacheStatus: func(t mcptool.Tool) error {
			return mcptool.AddNoArgs(ms, t, func(context.Context) (any, error) { return s.toolCacheStatus(), nil })
		},
	}
	for _, def := range toolsList() {
		name, _ := def["name"].(string)
		desc, _ := def["description"].(string)
		schema, err := json.Marshal(def["inputSchema"])
		if err != nil {
			return fmt.Errorf("tool %s: %w", name, err)
		}
		add, ok := handlers[name]
		if !ok {
			return fmt.Errorf("tool %s has no handler", name)
		}
		if err := add(mcptool.Tool{Name: name, Description: desc, InputSchema: schema}); err != nil {
			return fmt.Errorf("tool %s: %w", name, err)
		}
	}
	return nil
}

// checkIPResult is the check_ip payload: the engine's report, what was left
// out for size (asked again on its own, it is answered), and provenance.
type checkIPResult struct {
	*engine.Report
	Omitted    []string `json:"omitted,omitempty"`
	Provenance string   `json:"provenance"`
}

// checkIPArgs are check_ip's arguments; their names are its schema's. ips
// is required: mcptool refuses a call without it.
type checkIPArgs struct {
	IPs     []string `json:"ips"`
	Refresh bool     `json:"refresh"`
}

// ipsError is an argument error about ips (ADR-0002: a handler's own
// argument check is invalid_arguments naming the argument).
func ipsError(msg string) error {
	return mcptool.NewError(mcptool.CodeInvalidArguments, msg).With("argument", "ips")
}

func (s *server) toolCheckIP(_ context.Context, a checkIPArgs) (any, error) {
	if len(a.IPs) == 0 {
		return nil, ipsError(fmt.Sprintf("provide 'ips' (1-%d public addresses)", MaxPerCall))
	}
	// Validate everything before any network I/O, exactly as the CLI does.
	ips, err := ipaddr.ParseBatch(a.IPs, MaxPerCall)
	if err != nil {
		return nil, ipsError(err.Error())
	}
	if err := s.cfg.Ready(); err != nil {
		return nil, mcptool.NewError(CodeNoAPIKey, err.Error())
	}
	text, err := capResult(&checkIPResult{Report: s.eng.Lookup(ips, a.Refresh), Provenance: provenance})
	if err != nil {
		return nil, err
	}
	return mcptool.Text(text), nil
}

// capResult encodes the result, dropping results from the tail — named in
// omitted — while it is over the ceiling. What is measured is the text as it
// travels inside the JSON-RPC response, escaped a second time, not the inner
// JSON — and written as mcptool writes it: one line, HTML characters kept
// (onLine). The text sent is the very bytes measured: capResult returns
// them. The CLI's --json stays complete.
func capResult(r *checkIPResult) (string, error) {
	for {
		b, err := onLine(r)
		if err != nil {
			return "", mcptool.NewError(mcptool.CodeInternal, "the result could not be encoded")
		}
		wire, err := onLine(string(b))
		if err != nil {
			return "", mcptool.NewError(mcptool.CodeInternal, "the result could not be encoded")
		}
		if len(wire) <= maxResultBytes || len(r.Results) <= 1 {
			return string(b), nil
		}
		last := r.Results[len(r.Results)-1]
		r.Results = r.Results[:len(r.Results)-1]
		r.Omitted = append([]string{last.IP}, r.Omitted...)
	}
}

func (s *server) toolCacheStatus() any {
	sources := []string{} // "none configured" reads as an empty list, not null
	if s.cfg.HasIPAPI() {
		sources = append(sources, "ipapi.is")
	}
	if s.cfg.HasProxycheck() {
		sources = append(sources, "proxycheck.io")
	}
	st := (&cache.Store{Dir: s.cfg.CacheDir}).Stat()
	quota := map[string]any{"ipapi.is": "not exposed by its API"}
	if s.quota != nil {
		if u, err := s.quota(); err != nil {
			quota["proxycheck.io"] = map[string]any{"error": err.Error()}
		} else {
			quota["proxycheck.io"] = map[string]any{
				"queries_today": u.QueriesToday, "daily_limit": u.DailyLimit,
				"note": "proxycheck.io updates these counts about an hour late",
			}
		}
	}
	return map[string]any{
		"sources":         sources,
		"cache_dir":       st.Dir,
		"entries":         st.Entries,
		"ipapi_ttl_hours": s.cfg.IPAPITTL.Hours(),
		"proxycheck_ttl":  "clean results 1 hour; anonymous results until delist_datetime, at most 15 minutes",
		"quota":           quota,
	}
}

// onLine encodes v as mcptool writes a value: one line, HTML characters kept,
// no trailing newline.
func onLine(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
