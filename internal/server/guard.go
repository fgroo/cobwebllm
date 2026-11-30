package server

import (
	"log"
	"net"
	"net/http"
	"strings"
)

// mutatingAPI lists the control-API endpoints that change state. On the TCP listener they reject
// GET, HEAD and OPTIONS, so that an <img src> or a plain form cannot trigger them. The UI deletes
// harness profiles with DELETE, so DELETE stays allowed.
var mutatingAPI = map[string]bool{
	"wps/start": true, "wps/stop": true, "trust-ca": true, "proxy/toggle": true,
	"proxy/reset": true, "lan-bypass": true, "launch": true, "infer/config": true,
	"infer/llama/start": true, "infer/llama/stop": true, "toolgate/decide": true,
	"firewall/toggle": true, "cache/clear": true, "bypass": true, "shutdown": true,
	"demo": true, "profiles": true,
}

type originPolicy struct {
	hosts     map[string]bool
	port      string
	checkHost bool
}

// newOriginPolicy derives the acceptable Host headers from the listener address. A loopback
// address gives full DNS-rebinding protection. Binding all interfaces disables the host check
// (any address could then be legitimate), which is reported because the protection is weaker.
func newOriginPolicy(addr string) originPolicy {
	p := originPolicy{hosts: map[string]bool{"127.0.0.1": true, "localhost": true, "::1": true}, checkHost: true}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		log.Printf("[CobwebLLM] Same-Origin-Schutz: Adresse %q ohne Port — Host-Prüfung bleibt aktiv.", addr)
		host = addr
	}
	p.port = port
	if host == "" {
		p.checkHost = false
		log.Printf("[CobwebLLM] Same-Origin-Schutz: UI lauscht auf allen Schnittstellen (%s) — Schutz gegen DNS-Rebinding eingeschränkt.", addr)
		return p
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsUnspecified() {
			p.checkHost = false
			log.Printf("[CobwebLLM] Same-Origin-Schutz: UI lauscht auf allen Schnittstellen (%s) — Schutz gegen DNS-Rebinding eingeschränkt.", addr)
		}
		if ip.IsUnspecified() || ip.IsLoopback() {
			return p
		}
	}
	p.hosts[strings.ToLower(host)] = true
	return p
}

// sameOriginGuard wraps the mux of the TCP listener. Requests under /api and /ipc must be
// same-origin whenever they carry browser origin headers, and must address the listener by an
// allowed host and the bound port (stops cross-site requests and DNS rebinding). Hooks, SDKs and
// curl send neither header and pass. The Unix socket is served without this guard: it is 0600 and
// its callers send "Host: unix" or "Host: localhost".
func (s *Server) sameOriginGuard(next http.Handler) http.Handler {
	p := newOriginPolicy(s.Addr)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if !strings.HasPrefix(path, "/api/") && !strings.HasPrefix(path, "/ipc/") {
			next.ServeHTTP(w, r)
			return
		}
		if mutatingAPI[strings.TrimPrefix(path, "/api/")] {
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions:
				w.Header().Set("Allow", "POST, DELETE")
				writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Nur POST bzw. DELETE erlaubt; Zustand steht in /api/status"})
				return
			}
		}
		reject := func(reason string) {
			log.Printf("[CobwebLLM] Anfrage abgelehnt (%s): %s %s Host=%q Origin=%q Sec-Fetch-Site=%q",
				reason, r.Method, path, r.Host, r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site"))
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Nur Same-Origin-Anfragen erlaubt"})
		}
		host, port, err := net.SplitHostPort(r.Host)
		switch {
		case err != nil, p.port != "" && port != p.port:
			reject("Host/Port")
			return
		case p.checkHost && !p.hosts[strings.ToLower(host)]:
			reject("Host")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
			reject("Origin")
			return
		}
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
			reject("Sec-Fetch-Site")
			return
		}
		next.ServeHTTP(w, r)
	})
}
