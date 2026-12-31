package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeSpeedServer serves the endpoints the native providers use:
// Cloudflare's /__down and /__up, and LibreSpeed's garbage.php and
// empty.php. When failWith is non-zero every request answers with that
// status code instead.
func fakeSpeedServer(t *testing.T, failWith int, downCount, upCount *atomic.Int64) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	serveBytes := func(w http.ResponseWriter, r *http.Request) {
		if failWith != 0 {
			w.WriteHeader(failWith)
			return
		}
		n, _ := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
		if n > 0 {
			downCount.Add(1)
		}
		_, _ = w.Write(make([]byte, n))
	}
	serveUpload := func(w http.ResponseWriter, r *http.Request) {
		if failWith != 0 {
			w.WriteHeader(failWith)
			return
		}
		n, _ := io.Copy(io.Discard, r.Body)
		if n > 0 {
			upCount.Add(1)
		}
		fmt.Fprint(w, "ok")
	}

	mux.HandleFunc("/__down", serveBytes)
	mux.HandleFunc("/__up", serveUpload)
	mux.HandleFunc("/garbage.php", serveBytes)
	mux.HandleFunc("/empty.php", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			serveUpload(w, r)
			return
		}
		serveBytes(w, r)
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// speedTestConfigJSON builds a config payload for the executor under test.
func speedTestConfigJSON(t *testing.T, provider, serverURL string, minInterval int) json.RawMessage {
	t.Helper()
	cfg := map[string]interface{}{
		"provider":             provider,
		"server_url":           serverURL,
		"server_id":            "",
		"min_interval_seconds": strconv.Itoa(minInterval),
		"max_duration_seconds": "30",
		"max_bytes":            "4096",
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshalling config: %v", err)
	}
	return data
}

// TestSpeedTestValidateConfig covers the valid shapes and every invalid one
// the form can produce.
func TestSpeedTestValidateConfig(t *testing.T) {
	tests := []struct {
		name    string
		config  string
		wantErr string
	}{
		{name: "cloudflare without server url", config: `{"provider":"Cloudflare"}`},
		{name: "librespeed with server url", config: `{"provider":"LibreSpeed","server_url":"https://speed.example.net"}`},
		{name: "librespeed without a server", config: `{"provider":"LibreSpeed"}`},
		{name: "ookla", config: `{"provider":"Ookla"}`},
		{name: "numeric guard values as numbers", config: `{"provider":"cloudflare","min_interval_seconds":300,"max_bytes":1000}`},
		{name: "unknown provider", config: `{"provider":"Fast"}`, wantErr: "provider must be one of"},
		{name: "server url with bad scheme", config: `{"provider":"cloudflare","server_url":"ftp://speed.example.net"}`, wantErr: "http:// or https://"},
		{name: "server url with credentials", config: `{"provider":"cloudflare","server_url":"https://user@localhost"}`, wantErr: "must not contain credentials"},
		{name: "negative guard value", config: `{"provider":"cloudflare","min_interval_seconds":-5}`, wantErr: "must not be negative"},
		{name: "empty config", config: ``, wantErr: "empty config"},
	}

	exec := NewSpeedTestExecutor(http.DefaultClient)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := exec.ValidateConfig(json.RawMessage(tc.config))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected valid config, got error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
			}
		})
	}
}

// TestSpeedTestMeasureRunsAgainstProvider checks the success path for both
// native providers against a fake speed-test server.
func TestSpeedTestMeasureRunsAgainstProvider(t *testing.T) {
	tests := []struct {
		name       string
		provider   string
		serverPath string
	}{
		{name: "cloudflare", provider: "Cloudflare", serverPath: "/__down"},
		{name: "librespeed", provider: "LibreSpeed", serverPath: "/garbage.php"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var downCount, upCount atomic.Int64
			srv := fakeSpeedServer(t, 0, &downCount, &upCount)

			exec := NewSpeedTestExecutor(srv.Client())
			cfg := speedTestConfigJSON(t, tc.provider, srv.URL, 1)
			event := IPEvent{WANInterfaceID: 1, WANInterfaceName: "WAN"}

			res, err := exec.ExecuteWithResult(context.Background(), event, cfg)
			if err != nil {
				t.Fatalf("measure failed: %v", err)
			}
			if downCount.Load() == 0 {
				t.Errorf("expected the provider to request a download")
			}
			if upCount.Load() == 0 {
				t.Errorf("expected the provider to send an upload")
			}

			var result SpeedTestResult
			if err := json.Unmarshal(res, &result); err != nil {
				t.Fatalf("parsing result payload: %v", err)
			}
			if result.Provider != strings.ToLower(tc.provider) {
				t.Errorf("provider = %q, want %q", result.Provider, strings.ToLower(tc.provider))
			}
			if result.DownloadMbps <= 0 {
				t.Errorf("download_mbps = %v, want > 0", result.DownloadMbps)
			}
			if result.UploadMbps <= 0 {
				t.Errorf("upload_mbps = %v, want > 0", result.UploadMbps)
			}
			if result.MeasuredAt == "" {
				t.Error("measured_at is empty")
			}
			if !strings.Contains(result.Summary(), "Mbps") {
				t.Errorf("summary %q does not mention Mbps", result.Summary())
			}
		})
	}
}

// TestSpeedTestMeasureFailure checks that a provider error is surfaced with
// context instead of being reported as a measurement.
func TestSpeedTestMeasureFailure(t *testing.T) {
	var downCount, upCount atomic.Int64
	srv := fakeSpeedServer(t, http.StatusInternalServerError, &downCount, &upCount)

	exec := NewSpeedTestExecutor(srv.Client())
	cfg := speedTestConfigJSON(t, "Cloudflare", srv.URL, 1)
	event := IPEvent{WANInterfaceID: 1, WANInterfaceName: "WAN"}

	_, err := exec.ExecuteWithResult(context.Background(), event, cfg)
	if err == nil {
		t.Fatal("expected an error when the provider fails")
	}
	if !strings.Contains(err.Error(), "download failed") {
		t.Errorf("expected the error to mention the failing stage, got %q", err.Error())
	}
}

// TestSpeedTestBandwidthGuard checks that the minimum interval skips an
// automatic run and that an operator-triggered run bypasses it.
func TestSpeedTestBandwidthGuard(t *testing.T) {
	var downCount, upCount atomic.Int64
	srv := fakeSpeedServer(t, 0, &downCount, &upCount)

	exec := NewSpeedTestExecutor(srv.Client())
	cfg := speedTestConfigJSON(t, "Cloudflare", srv.URL, 3600)
	event := IPEvent{WANInterfaceID: 7, WANInterfaceName: "WAN"}

	run := func(ev IPEvent) (string, string) {
		t.Helper()
		type outcome struct{ status, message string }
		done := make(chan outcome, 1)
		exec.ExecuteAsync(context.Background(), ev, cfg, func(status, message, result string) {
			done <- outcome{status, message}
		})
		select {
		case o := <-done:
			return o.status, o.message
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for the speedtest run")
			return "", ""
		}
	}

	status, _ := run(event)
	if status != "success" {
		t.Fatalf("first run status = %q, want success", status)
	}

	status, msg := run(event)
	if status != "skipped" {
		t.Fatalf("second automatic run status = %q, want skipped", status)
	}
	if !strings.Contains(msg, "minimum interval") {
		t.Errorf("skip message %q does not explain the interval", msg)
	}

	// An operator-triggered run bypasses the interval.
	manual := event
	manual.Manual = true
	status, _ = run(manual)
	if status != "success" {
		t.Fatalf("manual run status = %q, want success", status)
	}
}

// TestNormalizeTriggerList covers the trigger list normalisation used by
// every action link.
func TestNormalizeTriggerList(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want []string
	}{
		{name: "single event", raw: "ip_changed", want: []string{"ip_changed"}},
		{name: "multiple events keep canonical order", raw: "ip_check_success,ip_changed",
			want: []string{"ip_changed", "ip_check_success"}},
		{name: "legacy both expands", raw: "both",
			want: []string{"ip_changed", "ip_unchanged_daily"}},
		{name: "duplicates collapse", raw: "ip_changed,ip_changed", want: []string{"ip_changed"}},
		{name: "unknown values dropped", raw: "nonsense", want: []string{"ip_changed"}},
		{name: "empty falls back", raw: "", want: []string{"ip_changed"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := NormalizeTriggerList(tc.raw)
			if len(got) != len(tc.want) {
				t.Fatalf("NormalizeTriggerList(%q) = %v, want %v", tc.raw, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("NormalizeTriggerList(%q) = %v, want %v", tc.raw, got, tc.want)
				}
			}
		})
	}
}

// TestFormatActionResult checks that a stored measurement is rendered for
// the History page and that an unknown payload is shown verbatim.
func TestFormatActionResult(t *testing.T) {
	payload, err := json.Marshal(SpeedTestResult{
		Provider:     "cloudflare",
		PingMs:       12.5,
		DownloadMbps: 340,
		UploadMbps:   42,
	})
	if err != nil {
		t.Fatalf("marshalling result: %v", err)
	}
	got := formatActionResult(string(payload))
	for _, want := range []string{"12.5 ms", "340.0 Mbps", "42.0 Mbps"} {
		if !strings.Contains(got, want) {
			t.Errorf("formatted result %q does not contain %q", got, want)
		}
	}
	if formatActionResult("") != "" {
		t.Error("an empty payload should render as an empty string")
	}
	if formatActionResult("not json") != "not json" {
		t.Error("an unknown payload should be shown verbatim")
	}
}

// seedServers puts a server list into the executor's cache so the tests do
// not depend on the network.
func seedServers(t *testing.T, exec *SpeedTestExecutor, provider string, servers []SpeedTestServer) {
	t.Helper()
	exec.servers.mu.Lock()
	defer exec.servers.mu.Unlock()
	exec.servers.servers[provider] = servers
	exec.servers.fetchedAt[provider] = time.Now()
}

// TestSpeedTestResolveTarget covers the server pickers: a server id is
// resolved against the provider's list, a server URL keeps the listed
// server's endpoint paths, and an explicit URL is used as given.
func TestSpeedTestResolveTarget(t *testing.T) {
	listed := []SpeedTestServer{
		{ID: "94", Name: "Amsterdam (Sharktech)", URL: "https://amsspeed.sharktech.net",
			DownloadPath: "backend/garbage.php", UploadPath: "backend/empty.php", PingPath: "backend/empty.php"},
		{ID: "95", Name: "Frankfurt (Example)", URL: "https://speed.example.net/backend",
			DownloadPath: "garbage.php", UploadPath: "empty.php", PingPath: "empty.php"},
	}

	tests := []struct {
		name         string
		provider     string
		serverID     string
		serverURL    string
		wantURL      string
		wantPaths    bool
		wantServerID string
	}{
		{name: "server id resolves to url and paths", provider: "librespeed", serverID: "94",
			wantURL: "https://amsspeed.sharktech.net", wantPaths: true, wantServerID: "94"},
		{name: "listed server url keeps its paths", provider: "librespeed",
			serverURL: "https://amsspeed.sharktech.net", wantURL: "https://amsspeed.sharktech.net", wantPaths: true},
		{name: "custom url is used as given", provider: "librespeed",
			serverURL: "https://my.server.example/backend", wantURL: "https://my.server.example/backend"},
		{name: "nothing selected on cloudflare", provider: "cloudflare"},
	}

	exec := NewSpeedTestExecutor(http.DefaultClient)
	seedServers(t, exec, "librespeed", listed)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := speedTestConfig{Provider: tc.provider, ServerID: tc.serverID, ServerURL: tc.serverURL}
			target, err := exec.resolveTarget(context.Background(), cfg, EgressConfig{})
			if err != nil {
				t.Fatalf("resolveTarget failed: %v", err)
			}
			if target.URL != tc.wantURL {
				t.Errorf("url = %q, want %q", target.URL, tc.wantURL)
			}
			if target.ServerID != tc.wantServerID {
				t.Errorf("server id = %q, want %q", target.ServerID, tc.wantServerID)
			}
			if tc.wantPaths && target.DownloadPath == "" {
				t.Error("expected the listed server's endpoint paths to be carried over")
			}
			if !tc.wantPaths && tc.serverURL != "" && target.DownloadPath != "" {
				t.Error("a custom URL should not inherit endpoint paths")
			}
		})
	}
}

// TestSpeedTestResolveTargetAutomatic checks that LibreSpeed without an
// explicit server picks one from the list. The list points at a closed port
// so the latency probe fails fast and the first server is used.
func TestSpeedTestResolveTargetAutomatic(t *testing.T) {
	exec := NewSpeedTestExecutor(http.DefaultClient)
	seedServers(t, exec, "librespeed", []SpeedTestServer{
		{ID: "94", Name: "Amsterdam (Sharktech)", URL: "http://127.0.0.1:1",
			DownloadPath: "backend/garbage.php", UploadPath: "backend/empty.php", PingPath: "backend/empty.php"},
	})

	target, err := exec.resolveTarget(context.Background(), speedTestConfig{Provider: "librespeed"}, EgressConfig{})
	if err != nil {
		t.Fatalf("resolveTarget failed: %v", err)
	}
	if target.ServerID != "94" {
		t.Errorf("server id = %q, want 94", target.ServerID)
	}
	if target.URL != "http://127.0.0.1:1" {
		t.Errorf("url = %q, want http://127.0.0.1:1", target.URL)
	}
	if target.DownloadPath != "backend/garbage.php" {
		t.Errorf("download path = %q, want backend/garbage.php", target.DownloadPath)
	}
}

// TestSpeedTestResolveTargetUnknownID checks that an unknown LibreSpeed
// server id is reported instead of silently measuring a different server.
func TestSpeedTestResolveTargetUnknownID(t *testing.T) {
	exec := NewSpeedTestExecutor(http.DefaultClient)
	seedServers(t, exec, "librespeed", []SpeedTestServer{{ID: "94", URL: "https://amsspeed.sharktech.net"}})

	_, err := exec.resolveTarget(context.Background(), speedTestConfig{
		Provider: "librespeed", ServerID: "does-not-exist",
	}, EgressConfig{})
	if err == nil {
		t.Fatal("expected an error for an unknown server id")
	}
	if !strings.Contains(err.Error(), "not in the librespeed server list") {
		t.Errorf("unexpected error: %v", err)
	}
}

// TestSpeedTestParseForm checks that the custom URL field is merged into
// the server URL, and that the picker wins over it.
func TestSpeedTestParseForm(t *testing.T) {
	exec := NewSpeedTestExecutor(http.DefaultClient)

	tests := []struct {
		name       string
		values     url.Values
		wantURL    string
		wantServer string
	}{
		{
			name: "custom url is used when the picker is empty",
			values: url.Values{
				"config_provider":          {"librespeed"},
				"config_server_url":        {""},
				"config_server_url_custom": {"https://my.server.example/backend"},
			},
			wantURL: "https://my.server.example/backend",
		},
		{
			name: "the picker wins over the custom url",
			values: url.Values{
				"config_provider":          {"librespeed"},
				"config_server_url":        {"https://speed.example.net/backend"},
				"config_server_url_custom": {"https://my.server.example/backend"},
			},
			wantURL: "https://speed.example.net/backend",
		},
		{
			name: "server id is kept",
			values: url.Values{
				"config_provider":   {"librespeed"},
				"config_server_id":  {"94"},
				"config_server_url": {""},
			},
			wantServer: "94",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data, err := exec.ParseForm(tc.values)
			if err != nil {
				t.Fatalf("ParseForm failed: %v", err)
			}
			var cfg speedTestConfig
			if err := json.Unmarshal(data, &cfg); err != nil {
				t.Fatalf("parsing config: %v", err)
			}
			if cfg.ServerURL != tc.wantURL {
				t.Errorf("server url = %q, want %q", cfg.ServerURL, tc.wantURL)
			}
			if cfg.ServerID != tc.wantServer {
				t.Errorf("server id = %q, want %q", cfg.ServerID, tc.wantServer)
			}
		})
	}
}

// TestSpeedTestServerLabel checks the picker labels.
func TestSpeedTestServerLabel(t *testing.T) {
	tests := []struct {
		name   string
		server SpeedTestServer
		want   string
	}{
		{
			name:   "sponsor and location",
			server: SpeedTestServer{ID: "1", Name: "Los Angeles, CA", Country: "United States", Sponsor: "Docomo Pacific"},
			want:   "Docomo Pacific — Los Angeles, CA, United States",
		},
		{
			name:   "sponsor already in the name",
			server: SpeedTestServer{ID: "1", Name: "Amsterdam, Netherlands (Sharktech)", Sponsor: "Sharktech"},
			want:   "Amsterdam, Netherlands (Sharktech)",
		},
		{
			name:   "name only",
			server: SpeedTestServer{ID: "1", Name: "Frankfurt"},
			want:   "Frankfurt",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.server.Label(); got != tc.want {
				t.Errorf("Label() = %q, want %q", got, tc.want)
			}
		})
	}
}
