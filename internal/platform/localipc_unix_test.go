//go:build !windows

package platform

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestServeLocalIPC(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "ipc.sock")
	mux := http.NewServeMux()
	mux.HandleFunc("/ipc/v1/ping", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Host", r.Host)
		w.WriteHeader(http.StatusTeapot)
	})
	cleanup, err := ServeLocalIPC(mux, sock)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	if st, err := os.Stat(sock); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("socket mode = %v, err = %v; want a 0600 socket", st, err)
	}
	cli := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", sock)
		},
	}}
	res, err := cli.Get("http://localhost/ipc/v1/ping")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusTeapot {
		t.Errorf("status = %d, want %d", res.StatusCode, http.StatusTeapot)
	}
	// Callers reach the socket with plain host names that the TCP guard would refuse.
	if res.Header.Get("X-Seen-Host") != "localhost" {
		t.Errorf("server saw Host %q, want localhost (no port)", res.Header.Get("X-Seen-Host"))
	}
	cleanup()
	if _, err := os.Stat(sock); !os.IsNotExist(err) {
		t.Errorf("socket file still exists after cleanup: %v", err)
	}
}

func TestDefaultLocalIPCPathFollowsXDGRuntimeDir(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/12345")
	if got, want := DefaultLocalIPCPath(), filepath.Join("/run/user/12345", filepath.Base(DefaultLocalIPCPath())); got != want || filepath.Base(got) == "" {
		t.Errorf("DefaultLocalIPCPath() = %q", got)
	}
}
