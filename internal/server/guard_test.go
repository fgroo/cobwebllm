package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cobwebllm/internal/capture/ipc"
)

// The request table from plan §3.1. "UI" requests carry what the browser sends for the UI's own
// page (Origin and Sec-Fetch-Site: same-origin); "cross-site" requests carry what a browser sends
// for a no-cors request from another page; SDK-style requests carry neither header.

type guardReq struct {
	name, method, target           string
	host, origin, sfs, contentType string
	want                           int
}

func runGuard(h http.Handler, q guardReq) *httptest.ResponseRecorder {
	var body io.Reader
	switch q.method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		body = strings.NewReader(`{}`)
	}
	req := httptest.NewRequest(q.method, "http://127.0.0.1:8898"+q.target, body)
	if q.host != "" {
		req.Host = q.host
	}
	if q.origin != "" {
		req.Header.Set("Origin", q.origin)
	}
	if q.sfs != "" {
		req.Header.Set("Sec-Fetch-Site", q.sfs)
	}
	if q.contentType != "" {
		req.Header.Set("Content-Type", q.contentType)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

const (
	uiOrigin = "http://127.0.0.1:8898"
	uiSite   = "same-origin"
)

func stubHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
}

func TestSameOriginGuardLoopbackListener(t *testing.T) {
	s := &Server{Addr: "127.0.0.1:8898"}
	h := s.sameOriginGuard(stubHandler())
	cases := []guardReq{
		{"cross-site simple POST to a mutating endpoint", "POST", "/api/bypass", "", "https://evil.example", "cross-site", "text/plain", 403},
		{"cross-site POST with forged same-origin header but foreign Origin", "POST", "/api/bypass", "", "https://evil.example", uiSite, "application/json", 403},
		{"same-origin JSON POST", "POST", "/api/bypass", "", uiOrigin, uiSite, "application/json", 200},
		{"same-origin bodyless POST", "POST", "/api/shutdown", "", uiOrigin, uiSite, "", 200},
		{"same-origin POST without Sec-Fetch-Site", "POST", "/api/bypass", "", uiOrigin, "", "application/json", 200},
		{"img-style GET on a mutating endpoint", "GET", "/api/cache/clear", "", "", "cross-site", "", 405},
		{"plain GET on a mutating endpoint (no headers)", "GET", "/api/proxy/toggle", "", "", "", "", 405},
		{"HEAD on a mutating endpoint", "HEAD", "/api/trust-ca", "", uiOrigin, uiSite, "", 405},
		{"OPTIONS on a mutating endpoint", "OPTIONS", "/api/launch", "", "https://evil.example", "cross-site", "", 405},
		{"same-origin DELETE keeps working", "DELETE", "/api/profiles?id=claude", "", uiOrigin, uiSite, "", 200},
		{"GET on profiles is rejected", "GET", "/api/profiles", "", uiOrigin, uiSite, "", 405},
		{"a-download navigation to the audit export", "GET", "/api/audit/export", "", "", uiSite, "", 200},
		{"UI GET status", "GET", "/api/status", "", "", uiSite, "", 200},
		{"UI GET status cross-site", "GET", "/api/status", "", "https://evil.example", "cross-site", "", 403},
		{"SDK-style GET without headers", "GET", "/api/harnesses", "", "", "", "", 200},
		{"DNS rebinding: Origin matches the foreign Host", "POST", "/api/bypass", "evil.example:8898", "http://evil.example:8898", uiSite, "application/json", 403},
		{"DNS rebinding read", "GET", "/api/audit", "evil.example:8898", "", uiSite, "", 403},
		{"localhost with port (Python hook transport)", "POST", "/ipc/v1/filter_request", "localhost:8898", "", "", "application/json", 200},
		{"localhost without port is rejected on TCP", "POST", "/ipc/v1/filter_request", "localhost", "", "", "application/json", 403},
		{"wrong port", "POST", "/api/bypass", "127.0.0.1:9999", "", "", "application/json", 403},
		{"IPv6 loopback with port", "POST", "/ipc/v1/filter_request", "[::1]:8898", "", "", "application/json", 200},
		{"socket-style Host on the TCP listener", "POST", "/ipc/v1/filter_request", "unix", "", "", "application/json", 403},
		{"Origin null (sandboxed frame)", "POST", "/api/bypass", "", "null", uiSite, "application/json", 403},
		{"Origin names a different host than the request (same site, other name)", "POST", "/api/bypass", "localhost:8898", uiOrigin, uiSite, "application/json", 403},
		{"static UI is not guarded", "GET", "/", "", "", "", "", 200},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := runGuard(h, c)
			if rec.Code != c.want {
				t.Errorf("%s %s Host=%q Origin=%q Sec-Fetch-Site=%q -> %d, want %d (body %s)",
					c.method, c.target, c.host, c.origin, c.sfs, rec.Code, c.want, strings.TrimSpace(rec.Body.String()))
			}
			if c.want == http.StatusMethodNotAllowed && rec.Header().Get("Allow") != "POST, DELETE" {
				t.Errorf("Allow header = %q", rec.Header().Get("Allow"))
			}
		})
	}
}

func TestSameOriginGuardNonLoopbackListener(t *testing.T) {
	all := (&Server{Addr: "0.0.0.0:8898"}).sameOriginGuard(stubHandler())
	if rec := runGuard(all, guardReq{"LAN client, any host", "POST", "/api/bypass", "192.168.1.5:8898", "", "", "application/json", 200}); rec.Code != 200 {
		t.Errorf("bound to all interfaces: LAN host rejected with %d", rec.Code)
	}
	if rec := runGuard(all, guardReq{"LAN client, wrong port", "POST", "/api/bypass", "192.168.1.5:9999", "", "", "application/json", 403}); rec.Code != 403 {
		t.Errorf("bound to all interfaces: wrong port accepted with %d", rec.Code)
	}
	if rec := runGuard(all, guardReq{"cross-site still blocked", "POST", "/api/bypass", "192.168.1.5:8898", "https://evil.example", "cross-site", "text/plain", 403}); rec.Code != 403 {
		t.Errorf("bound to all interfaces: cross-site request accepted with %d", rec.Code)
	}

	named := (&Server{Addr: "myhost.local:8898"}).sameOriginGuard(stubHandler())
	if rec := runGuard(named, guardReq{"bound host accepted", "POST", "/api/bypass", "myhost.local:8898", "", "", "application/json", 200}); rec.Code != 200 {
		t.Errorf("bound hostname rejected with %d", rec.Code)
	}
	if rec := runGuard(named, guardReq{"loopback still accepted", "POST", "/api/bypass", "127.0.0.1:8898", "", "", "application/json", 200}); rec.Code != 200 {
		t.Errorf("loopback rejected with %d", rec.Code)
	}
	if rec := runGuard(named, guardReq{"other host rejected", "POST", "/api/bypass", "other.local:8898", "", "", "application/json", 403}); rec.Code != 403 {
		t.Errorf("other host accepted with %d", rec.Code)
	}
}

// The guard must sit in front of the real routes, and every entry of mutatingAPI must be a route
// that actually exists — otherwise the list silently drifts from the mux.
func TestGuardWrapsTheRealMuxAndMutatingListMatchesRoutes(t *testing.T) {
	s := &Server{Addr: "127.0.0.1:8898", IPCAdapter: ipc.NewHandler(nil)}
	mux, err := s.newMux()
	if err != nil {
		t.Fatal(err)
	}
	for path := range mutatingAPI {
		if _, pattern := mux.Handler(httptest.NewRequest("POST", "/api/"+path, nil)); pattern == "" {
			t.Errorf("/api/%s is listed as mutating but not registered", path)
		}
	}
	h := s.sameOriginGuard(mux)
	if rec := runGuard(h, guardReq{"img GET hits the guard before the handler", "GET", "/api/cache/clear", "", "", "", "", 405}); rec.Code != 405 {
		t.Errorf("GET /api/cache/clear -> %d, want 405", rec.Code)
	}
	if rec := runGuard(h, guardReq{"cross-site POST blocked", "POST", "/api/bypass", "", "https://evil.example", "cross-site", "text/plain", 403}); rec.Code != 403 {
		t.Errorf("cross-site POST /api/bypass -> %d, want 403", rec.Code)
	}
}
