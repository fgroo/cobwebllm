//go:build windows

package platform

import (
	"errors"
	"net/http"
)

// DefaultLocalIPCPath is empty: local socket IPC is not available on this platform yet
// (a named pipe would be the equivalent).
func DefaultLocalIPCPath() string { return "" }

// ServeLocalIPC reports the missing capability instead of pretending to listen.
func ServeLocalIPC(http.Handler, string) (func(), error) {
	return nil, errors.New("local socket IPC is not available on this platform")
}
