// Package patchctl holds repo-level assets compiled into the binary.
package patchctl

import _ "embed"

// DefaultBaseline is baseline.json as it was when the binary was built. It is
// the last-resort fallback when no fresher baseline can be loaded.
//
//go:embed baseline.json
var DefaultBaseline []byte
