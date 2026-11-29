package mcp

// The codes of vpn-lookup's tool errors beside mcptool's own
// invalid_arguments, missing_argument and internal_error (ADR-0002).
// usage.md's recovery table lists every one; usage_test.go pins that.
const (
	CodeNoAPIKey = "no_api_key" // no source has a key
)
