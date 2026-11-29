package mcp

import (
	"io"
	"log/slog"
	"os"

	"github.com/nlink-jp/mcptool"

	"github.com/nlink-jp/vpn-lookup/internal/config"
	"github.com/nlink-jp/vpn-lookup/internal/engine"
	"github.com/nlink-jp/vpn-lookup/internal/proxycheck"
)

// serverName is the name the server reports when a client opens it, and what
// a client lists the server as.
const serverName = "vpn-lookup"

// Looker is the part of the engine check_ip calls, so tests can stand in.
type Looker interface {
	Lookup(ips []string, noCache bool) *engine.Report
}

// Options are the server's dependencies. Engine is the same engine the CLI
// uses, so MCP and CLI behaviour cannot diverge. Quota reads proxycheck.io's
// daily usage; nil when that source has no key.
type Options struct {
	Config  *config.Config
	Engine  Looker
	Quota   func() (*proxycheck.Usage, error)
	Version string
	// Log receives the protocol layer's diagnostics (Warn and above); nil
	// means os.Stderr. stdout belongs to the JSON-RPC stream.
	Log io.Writer
}

type server struct {
	cfg     *config.Config
	eng     Looker
	quota   func() (*proxycheck.Usage, error)
	version string
	log     io.Writer
}

// New returns the MCP server over o, its tools registered in their listed
// order. Serve it with mcptool/serve's Run. The protocol — both eras,
// framing, versions, cancellation — is nlink-jp/mcp's (organization ADR-030,
// ADR-0001); the tool conventions — argument decoding, structured errors,
// results, serving — are nlink-jp/mcptool's (organization ADR-031, ADR-0002).
// Diagnostics (Warn and above) go to o.Log, or to os.Stderr: stdout belongs
// to the JSON-RPC stream.
func New(o Options) (*mcptool.Server, error) {
	s := &server{cfg: o.Config, eng: o.Engine, quota: o.Quota, version: o.Version, log: o.Log}
	if s.log == nil {
		s.log = os.Stderr
	}
	ms, err := mcptool.New(mcptool.Info{Name: serverName, Version: s.version, Instructions: Instructions}, mcptool.Options{
		Logger: slog.New(slog.NewTextHandler(s.log, &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		return nil, err
	}
	if err := s.register(ms); err != nil {
		return nil, err
	}
	return ms, nil
}
