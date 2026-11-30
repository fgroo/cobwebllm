package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"cobwebllm/internal/core"
	"cobwebllm/internal/events"
	"cobwebllm/internal/parser"
	"cobwebllm/internal/platform"
	"cobwebllm/internal/profiles"
)

var pinnedBypassSuffixes = []string{
	"windowsupdate.com",
	"update.microsoft.com",
	"login.microsoftonline.com",
	"apple.com",
	"icloud.com",
	"accounts.google.com",
	"clients2.google.com",
	"safebrowsing.googleapis.com",
	"ocsp.",
	"crl.",
}

type Adapter struct {
	Addr         string
	CA           *CA
	Pipeline     *core.Pipeline
	Profiles     *profiles.Store
	Bus          *events.Bus
	ProxyManager *platform.SystemProxyManager

	httpClient *http.Client

	mu                sync.RWMutex
	wpsActive         bool
	wpsExpiresAt      time.Time
	authorizedProcs   map[string]bool
	activeHarnessName string
	activeHarnessPath string
	uiBypassPort      string
}

func NewAdapter(
	addr string,
	ca *CA,
	pipeline *core.Pipeline,
	profStore *profiles.Store,
	bus *events.Bus,
	pm *platform.SystemProxyManager,
	uiPort string,
) *Adapter {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   20 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	a := &Adapter{
		Addr: addr, CA: ca, Pipeline: pipeline, Profiles: profStore, Bus: bus,
		ProxyManager: pm, httpClient: &http.Client{Transport: transport},
		authorizedProcs: make(map[string]bool), uiBypassPort: uiPort,
	}
	if profStore != nil {
		for _, pr := range profStore.List() {
			if pr.ProcessName != "" {
				a.authorizedProcs[strings.ToLower(pr.ProcessName)] = true
			}
		}
	}
	return a
}

func (a *Adapter) Start() error {
	srv := &http.Server{Addr: a.Addr, Handler: a}
	return srv.ListenAndServe()
}

func (a *Adapter) StartWPS(duration time.Duration, enableSysProxy bool) error {
	if enableSysProxy {
		if err := a.ProxyManager.Enable(); err != nil {
			return err
		}
	}
	a.mu.Lock()
	a.wpsActive = true
	a.wpsExpiresAt = time.Now().Add(duration)
	a.mu.Unlock()

	a.Bus.Publish("wps_status", map[string]interface{}{
		"active": true, "expires_in": int(duration.Seconds()), "system_proxy": enableSysProxy,
		"message": "Schnelles IPv4/IPv6-Radar aktiv (500 ms)… Sende eine Nachricht im Harness oder kopple direkt.",
	})
	go a.wpsRadarLoop(duration)
	return nil
}

func (a *Adapter) StopWPS() {
	a.mu.Lock()
	was := a.wpsActive
	a.wpsActive = false
	a.mu.Unlock()
	if was {
		a.Bus.Publish("wps_status", map[string]interface{}{"active": false, "message": "WPS-Radar beendet"})
	}
}

func (a *Adapter) IsWPSActive() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.wpsActive && time.Now().Before(a.wpsExpiresAt)
}

func (a *Adapter) AuthorizeProcess(name, fullPath string) {
	ln := strings.ToLower(strings.TrimSpace(name))
	if ln == "" {
		return
	}
	a.mu.Lock()
	a.authorizedProcs[ln] = true
	a.activeHarnessName = name
	if fullPath != "" {
		a.activeHarnessPath = fullPath
	}
	a.mu.Unlock()
}

func (a *Adapter) StatusFields() map[string]interface{} {
	a.mu.RLock()
	defer a.mu.RUnlock()
	procs := make([]string, 0, len(a.authorizedProcs))
	for k := range a.authorizedProcs {
		procs = append(procs, k)
	}
	rem := 0
	if a.wpsActive && time.Now().Before(a.wpsExpiresAt) {
		rem = int(time.Until(a.wpsExpiresAt).Seconds())
	}
	return map[string]interface{}{
		"proxy_addr":          a.Addr,
		"system_proxy_active": a.ProxyManager.IsActive(),
		"system_proxy_mode":   a.ProxyManager.ProxyMode(),
		"wps_active":          a.wpsActive && time.Now().Before(a.wpsExpiresAt),
		"wps_remaining_sec":   rem,
		"authorized_procs":    procs,
		"active_harness_name": a.activeHarnessName,
		"active_harness_path": a.activeHarnessPath,
		"ca_cert_path":        a.CA.CertPath,
		"ca_trusted":          platform.IsCATrusted(a.CA.CertPath),
		"ca_env_prepared":     platform.CAEnvPrepared(a.CA.CertPath),
	}
}

func (a *Adapter) wpsRadarLoop(duration time.Duration) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.Now().Add(duration)
	reported := make(map[string]bool)

	scanOnce := func() {
		conns := platform.ScanActiveLLMConnections()
		var fresh []platform.ActiveConnection
		for _, c := range conns {
			key := c.Key // one entry per process on Linux; per name on Windows, as before
			if !reported[key] {
				reported[key] = true
				fresh = append(fresh, c)
			}
		}
		if len(fresh) > 0 {
			a.Bus.Publish("wps_radar_candidates", map[string]interface{}{"candidates": fresh})
		}
	}

	scanOnce()
	for range ticker.C {
		if !a.IsWPSActive() || time.Now().After(deadline) {
			a.StopWPS()
			return
		}
		scanOnce()
	}
}

func (a *Adapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		a.handleConnect(w, r)
		return
	}
	proc := lookupClientProcess(r.RemoteAddr)
	a.handleInterceptedHTTP(w, r, "http", r.Host, proc)
}

func (a *Adapter) handleConnect(w http.ResponseWriter, r *http.Request) {
	targetHost := r.Host
	if !strings.Contains(targetHost, ":") {
		targetHost += ":443"
	}
	hostOnly, _, _ := net.SplitHostPort(targetHost)
	proc := lookupClientProcess(r.RemoteAddr)

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking nicht unterstützt", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		return
	}

	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	if targetHost == a.uiBypassPort || !a.shouldMITM(hostOnly, proc) {
		a.blindTunnel(clientConn, targetHost)
		return
	}

	leafCert, err := a.CA.CertForHost(hostOnly)
	if err != nil {
		clientConn.Close()
		return
	}
	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		tlsConn.Close()
		return
	}
	defer tlsConn.Close()

	br := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if req.Host == "" {
			req.Host = targetHost
		}
		rw := newConnResponseWriter(tlsConn)
		a.handleInterceptedHTTP(rw, req, "https", req.Host, proc)
		rw.finish()
		if req.Close {
			return
		}
	}
}

func (a *Adapter) shouldMITM(hostOnly string, proc platform.ProcessInfo) bool {
	// Power-Button Bypass Mode: pure TCP blindTunnel without touching TLS at all!
	if a.Pipeline != nil && a.Pipeline.IsBypassed() {
		return false
	}
	lh := strings.ToLower(strings.TrimSpace(hostOnly))
	for _, suf := range pinnedBypassSuffixes {
		if strings.HasSuffix(lh, suf) || strings.Contains(lh, suf) {
			return false
		}
	}
	a.mu.RLock()
	authProc := a.authorizedProcs[strings.ToLower(proc.Name)]
	wps := a.wpsActive && time.Now().Before(a.wpsExpiresAt)
	a.mu.RUnlock()

	if authProc {
		return true
	}
	if platform.IsMajorBrowser(proc.Name) {
		return false
	}
	return wps || proc.Name != ""
}

func (a *Adapter) blindTunnel(clientConn net.Conn, targetHost string) {
	defer clientConn.Close()
	upConn, err := net.DialTimeout("tcp", targetHost, 15*time.Second)
	if err != nil {
		return
	}
	defer upConn.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(upConn, clientConn) }()
	go func() { defer wg.Done(); _, _ = io.Copy(clientConn, upConn) }()
	wg.Wait()
}

func (a *Adapter) handleInterceptedHTTP(w http.ResponseWriter, r *http.Request, scheme, host string, proc platform.ProcessInfo) {
	targetURL := r.URL.String()
	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		targetURL = fmt.Sprintf("%s://%s%s", scheme, host, r.URL.RequestURI())
	}

	rawBody, err := readAndDecompressRequest(r)
	if err != nil {
		http.Error(w, "Fehler beim Lesen der Anfrage", http.StatusBadRequest)
		return
	}

	// Power-Button Bypass Mode: even already-open keep-alive tunnels forward 100% unfiltered!
	if a.Pipeline != nil && a.Pipeline.IsBypassed() {
		a.forwardPlain(w, r, targetURL, rawBody)
		return
	}

	if r.Method != http.MethodPost {
		a.forwardPlain(w, r, targetURL, rawBody)
		return
	}

	tc, perr := a.Pipeline.ProcessIncomingRequest(r.Context(), "env_proxy", proc.Name, proc.Path, proc.PID, host, r.URL.Path, rawBody)
	if tc == nil && perr == nil {
		a.forwardPlain(w, r, targetURL, rawBody)
		return
	}

	a.registerDetectedHarness(proc, tc.Parsed)

	if perr != nil {
		http.Error(w, "Klassifizierung abgebrochen: "+perr.Error(), http.StatusGatewayTimeout)
		return
	}
	if tc.Outcome.Blocked {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, `{"error":{"message":"CobwebLLM blockiert: %s","type":"cobwebllm_policy_block"}}`, strings.ReplaceAll(tc.Outcome.BlockReason, `"`, `'`))
		return
	}

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, bytes.NewReader(tc.Outcome.RewrittenBody))
	if err != nil {
		errMsg := "Upstream-Request-Fehler: " + err.Error()
		a.Bus.Publish("request_error", map[string]interface{}{"stage": "upstream", "message": errMsg, "model_id": tc.Parsed.ModelID})
		a.Pipeline.RecordError(tc, "upstream_error", errMsg)
		http.Error(w, errMsg, http.StatusBadGateway)
		return
	}
	copyHeadersForUpstream(r.Header, upReq.Header)
	upReq.ContentLength = int64(len(tc.Outcome.RewrittenBody))
	upReq.Header.Del("Content-Encoding")
	upReq.Header.Set("Accept-Encoding", "identity")

	upResp, err := a.httpClient.Do(upReq)
	if err != nil {
		errMsg := "Endpoint nicht erreichbar: " + err.Error()
		a.Bus.Publish("request_error", map[string]interface{}{"stage": "upstream", "message": errMsg, "model_id": tc.Parsed.ModelID})
		a.Pipeline.RecordError(tc, "upstream_error", errMsg)
		http.Error(w, errMsg, http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()

	copyResponseHeaders(upResp.Header, w.Header())

	contentType := strings.ToLower(upResp.Header.Get("Content-Type"))
	isSSE := strings.Contains(contentType, "text/event-stream") || (tc.Parsed.Stream && upResp.StatusCode == 200 && !strings.Contains(contentType, "application/json"))

	a.Pipeline.NotifyResponseStart(tc, isSSE, upResp.StatusCode)
	sp := a.Pipeline.NewStreamProcessor(tc)

	var respSummary *parser.ResponseSummary
	if isSSE {
		w.Header().Del("Content-Length")
		w.Header().Del("Content-Encoding")
		w.WriteHeader(upResp.StatusCode)

		var srcReader io.Reader = upResp.Body
		if strings.Contains(strings.ToLower(upResp.Header.Get("Content-Encoding")), "gzip") {
			if gz, gerr := gzip.NewReader(upResp.Body); gerr == nil {
				defer gz.Close()
				srcReader = gz
			}
		}
		respSummary, _ = sp.ProcessSSE(r.Context(), srcReader, w)
	} else {
		rawRespBytes, _ := readResponseBody(upResp)
		rewrittenResp, sum, _ := sp.ProcessNonStreamingJSON(r.Context(), rawRespBytes)
		respSummary = sum
		w.Header().Del("Content-Encoding")
		w.Header().Set("Content-Length", strconv.Itoa(len(rewrittenResp)))
		w.WriteHeader(upResp.StatusCode)
		_, _ = w.Write(rewrittenResp)
	}

	a.Pipeline.FinalizeTurn(tc, respSummary)
}

func (a *Adapter) registerDetectedHarness(proc platform.ProcessInfo, parsed *parser.ParsedRequest) {
	a.mu.Lock()
	wasWPS := a.wpsActive && time.Now().Before(a.wpsExpiresAt)
	if proc.Name != "" && proc.Name != "unbekannt" {
		a.authorizedProcs[strings.ToLower(proc.Name)] = true
		a.activeHarnessName = proc.Name
		if proc.Path != "" {
			a.activeHarnessPath = proc.Path
		}
	}
	if wasWPS {
		a.wpsActive = false
	}
	a.mu.Unlock()

	if a.Profiles != nil && proc.Name != "" && proc.Name != "unbekannt" && proc.Path != "" {
		a.Profiles.Upsert(profiles.HarnessProfile{
			Name: platform.ExecutableStem(proc.Name), ProcessName: proc.Name,
			Command: proc.Path, Kind: "gui", CaptureMode: "env_proxy",
		})
	}
	if wasWPS {
		a.Bus.Publish("wps_paired", map[string]interface{}{
			"harness": proc.Name, "path": proc.Path, "pid": proc.PID,
			"model_id": parsed.ModelID, "protocol": string(parsed.Protocol), "endpoint": parsed.Endpoint,
		})
	}
}

func (a *Adapter) forwardPlain(w http.ResponseWriter, r *http.Request, targetURL string, body []byte) {
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	copyHeadersForUpstream(r.Header, upReq.Header)
	upReq.ContentLength = int64(len(body))
	resp, err := a.httpClient.Do(upReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	copyResponseHeaders(resp.Header, w.Header())
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func lookupClientProcess(remoteAddr string) platform.ProcessInfo {
	_, portStr, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return platform.ProcessInfo{Name: "lokaler-client"}
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return platform.ProcessInfo{Name: "lokaler-client"}
	}
	return platform.LookupProcessByLocalPort(uint16(portNum))
}

func readAndDecompressRequest(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	defer r.Body.Close()
	if strings.Contains(strings.ToLower(r.Header.Get("Content-Encoding")), "gzip") {
		gz, err := gzip.NewReader(r.Body)
		if err == nil {
			defer gz.Close()
			return io.ReadAll(gz)
		}
	}
	return io.ReadAll(r.Body)
}

func readResponseBody(resp *http.Response) ([]byte, error) {
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Encoding")), "gzip") {
		gz, err := gzip.NewReader(resp.Body)
		if err == nil {
			defer gz.Close()
			return io.ReadAll(gz)
		}
	}
	return io.ReadAll(resp.Body)
}

func copyHeadersForUpstream(src, dst http.Header) {
	for k, vals := range src {
		lk := strings.ToLower(k)
		if lk == "proxy-connection" || lk == "proxy-authorization" || lk == "connection" || lk == "keep-alive" || lk == "te" || lk == "transfer-encoding" || lk == "upgrade" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(src, dst http.Header) {
	for k, vals := range src {
		lk := strings.ToLower(k)
		if lk == "connection" || lk == "keep-alive" || lk == "transfer-encoding" || lk == "upgrade" {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

type connResponseWriter struct {
	conn        net.Conn
	bw          *bufio.Writer
	header      http.Header
	wroteHeader bool
	chunked     bool
}

func newConnResponseWriter(conn net.Conn) *connResponseWriter {
	return &connResponseWriter{conn: conn, bw: bufio.NewWriterSize(conn, 16*1024), header: make(http.Header)}
}

func (c *connResponseWriter) Header() http.Header { return c.header }

func (c *connResponseWriter) WriteHeader(statusCode int) {
	if c.wroteHeader {
		return
	}
	c.wroteHeader = true
	statusText := http.StatusText(statusCode)
	if statusText == "" {
		statusText = "OK"
	}
	_, _ = fmt.Fprintf(c.bw, "HTTP/1.1 %d %s\r\n", statusCode, statusText)
	if c.header.Get("Content-Length") == "" {
		c.chunked = true
		c.header.Set("Transfer-Encoding", "chunked")
	}
	_ = c.header.Write(c.bw)
	_, _ = c.bw.WriteString("\r\n")
	_ = c.bw.Flush()
}

func (c *connResponseWriter) Write(p []byte) (int, error) {
	if !c.wroteHeader {
		c.WriteHeader(http.StatusOK)
	}
	if len(p) == 0 {
		return 0, nil
	}
	if c.chunked {
		_, err := fmt.Fprintf(c.bw, "%x\r\n", len(p))
		if err != nil {
			return 0, err
		}
		n, err := c.bw.Write(p)
		if err != nil {
			return n, err
		}
		_, err = c.bw.WriteString("\r\n")
		return n, err
	}
	return c.bw.Write(p)
}

func (c *connResponseWriter) Flush() { _ = c.bw.Flush() }

func (c *connResponseWriter) finish() {
	if !c.wroteHeader {
		c.WriteHeader(http.StatusOK)
	}
	if c.chunked {
		_, _ = c.bw.WriteString("0\r\n\r\n")
	}
	_ = c.bw.Flush()
}
