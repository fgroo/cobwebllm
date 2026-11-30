// Package cobwebllmsdk provides a zero-dependency Unix Domain Socket / HTTP Direct-IPC client
// for integrating your Go Custom-Harness directly into CobwebLLM v3.4 (zero proxy, zero CA).
package cobwebllmsdk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

type Client struct {
	HarnessName string
	BaseURL     string
	HTTPClient  *http.Client
}

func NewUnixClient(harnessName, socketPath string) *Client {
	if socketPath == "" {
		socketPath = os.Getenv("COBWEBLLM_IPC_SOCK")
		if socketPath == "" {
			socketPath = os.Getenv("SUPERFILTER_IPC_SOCK") //lint:allow-legacy-name
		}
	}
	if socketPath == "" {
		dir := os.Getenv("XDG_RUNTIME_DIR")
		if dir == "" {
			dir = os.TempDir()
		}
		socketPath = filepath.Join(dir, fmt.Sprintf("cobwebllm-%d.sock", os.Getuid()))
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{
		HarnessName: harnessName,
		BaseURL:     "http://unix",
		HTTPClient:  &http.Client{Transport: tr, Timeout: 20 * time.Second},
	}
}

type FilterResponse struct {
	IsLLM     bool            `json:"is_llm"`
	TurnID    string          `json:"turn_id"`
	SessionID string          `json:"session_id"`
	Blocked   bool            `json:"blocked"`
	Reason    string          `json:"reason"`
	Body      json.RawMessage `json:"body"`
}

func (c *Client) FilterRequest(ctx context.Context, targetURL string, rawBody []byte) (*FilterResponse, error) {
	payload := map[string]interface{}{
		"adapter":      "direct_ipc",
		"harness_name": c.HarnessName,
		"target_url":   targetURL,
		"body":         json.RawMessage(rawBody),
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/ipc/v1/filter_request", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out FilterResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}
