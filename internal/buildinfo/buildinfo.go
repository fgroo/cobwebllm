// Package buildinfo carries the identity of a build. Release builds set the variables with
//
//	-ldflags "-X cobwebllm/internal/buildinfo.Version=$(cat VERSION) -X cobwebllm/internal/buildinfo.Commit=$(git rev-parse --short HEAD)"
//
// Nothing else in the tree may contain a version string; the UI reads it from /api/status.
package buildinfo

var (
	Version = "v0.1.21"
	Brand   = "CobwebLLM"
	Commit  = "unknown"
)
