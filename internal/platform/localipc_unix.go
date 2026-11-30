//go:build !windows

package platform

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
)

// DefaultLocalIPCPath returns $XDG_RUNTIME_DIR/cobwebllm-$UID.sock, or the same name under the
// temp directory when no runtime dir is set. A 0600 Unix socket: only the same user can connect,
// which is the local-IPC protection on Linux and macOS (the TCP listener uses the same-origin guard).
func DefaultLocalIPCPath() string {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = os.TempDir()
	}
	return filepath.Join(dir, fmt.Sprintf("cobwebllm-%d.sock", os.Getuid()))
}

// ServeLocalIPC exposes the handler over a Unix domain socket and returns a cleanup function.
// Callers send "Host: unix" or "Host: localhost"; the TCP same-origin guard is not applied here.
func ServeLocalIPC(handler http.Handler, sockPath string) (func(), error) {
	if sockPath == "" {
		sockPath = DefaultLocalIPCPath()
	}
	// A socket file left behind by a crashed instance is stale; a live one is protected by the
	// single-instance lock taken at start.
	_ = os.Remove(sockPath)
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(sockPath, 0o600)
	srv := &http.Server{Handler: handler}
	go func() {
		_ = srv.Serve(ln)
	}()
	return func() {
		_ = srv.Close()
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}, nil
}
