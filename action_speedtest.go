package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SpeedTestType is the action type id of the SpeedTest action.
const SpeedTestType = "speedtest"

// Supported speedtest providers.
const (
	SpeedTestProviderCloudflare = "cloudflare"
	SpeedTestProviderOokla      = "ookla"
	SpeedTestProviderLibreSpeed = "librespeed"
)

// Preferred defaults of the bandwidth guard. They are pre-filled in the
// config form so a freshly created action is safe to run.
const (
	speedTestDefaultMinIntervalSecs = 300
	speedTestDefaultMaxDurationSecs = 60
	speedTestDefaultMaxBytes        = 100_000_000
)

// speedTestConfig is the persisted configuration of a SpeedTest action.
// Numeric values are kept as strings — like every other action config in
// this app — and parsed leniently, so API clients may send either a string
// or a number.
type speedTestConfig struct {
	Provider           string  `json:"provider"`
	ServerURL          string  `json:"server_url"`
	ServerID           string  `json:"server_id"`
	MinIntervalSeconds flexInt `json:"min_interval_seconds"`
	MaxDurationSeconds flexInt `json:"max_duration_seconds"`
	MaxBytes           flexInt `json:"max_bytes"`
}

// flexInt is an integer that accepts a JSON number or a JSON string
// holding a number.
type flexInt int64

// UnmarshalJSON implements json.Unmarshaler.
func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid number %q: %w", s, err)
	}
	*f = flexInt(v)
	return nil
}

// provider returns the normalized provider id.
func (c speedTestConfig) provider() string {
	return strings.ToLower(strings.TrimSpace(c.Provider))
}

// minInterval returns the bandwidth guard's minimum gap between two tests.
func (c speedTestConfig) minInterval() time.Duration {
	if c.MinIntervalSeconds <= 0 {
		return speedTestDefaultMinIntervalSecs * time.Second
	}
	return time.Duration(c.MinIntervalSeconds) * time.Second
}

// maxDuration returns the cap on a single run.
func (c speedTestConfig) maxDuration() time.Duration {
	if c.MaxDurationSeconds <= 0 {
		return speedTestDefaultMaxDurationSecs * time.Second
	}
	return time.Duration(c.MaxDurationSeconds) * time.Second
}

// maxBytes returns the cap on bytes transferred per run.
func (c speedTestConfig) maxBytes() int64 {
	if c.MaxBytes <= 0 {
		return speedTestDefaultMaxBytes
	}
	return int64(c.MaxBytes)
}

// SpeedTestResult is the structured measurement a run produces. It is
// stored as JSON on the action run row and rendered on the WAN interface
// card.
type SpeedTestResult struct {
	Provider     string  `json:"provider"`
	Server       string  `json:"server,omitempty"`
	PingMs       float64 `json:"ping_ms"`
	DownloadMbps float64 `json:"download_mbps"`
	UploadMbps   float64 `json:"upload_mbps"`
	MeasuredAt   string  `json:"measured_at"`
}

// Summary renders the measurement as a one-line human-readable string.
func (r SpeedTestResult) Summary() string {
	return fmt.Sprintf("ping %.1f ms · down %.1f Mbps · up %.1f Mbps",
		r.PingMs, r.DownloadMbps, r.UploadMbps)
}

// formatActionResult renders a stored result payload for display. Unknown
// payloads are shown verbatim so no information is lost.
func formatActionResult(raw string) string {
	if raw == "" {
		return ""
	}
	var r SpeedTestResult
	if err := json.Unmarshal([]byte(raw), &r); err == nil && r.Provider != "" {
		return r.Summary()
	}
	return raw
}

// SpeedTestExecutor measures throughput and latency of a WAN interface.
type SpeedTestExecutor struct {
	baseClient *http.Client

	// mu guards lastRuns, the bandwidth guard's record of when each WAN
	// interface was last measured.
	mu       sync.Mutex
	lastRuns map[int64]time.Time
}

// NewSpeedTestExecutor creates a SpeedTest executor using the given client
// as the base for egress-aware client construction.
func NewSpeedTestExecutor(baseClient *http.Client) *SpeedTestExecutor {
	return &SpeedTestExecutor{
		baseClient: baseClient,
		lastRuns:   map[int64]time.Time{},
	}
}

func (e *SpeedTestExecutor) Type() string { return SpeedTestType }

func (e *SpeedTestExecutor) DisplayName() string { return "SpeedTest" }

func (e *SpeedTestExecutor) Description() string {
	return "Measure download/upload throughput and latency of a WAN interface after every successful IP check."
}

func (e *SpeedTestExecutor) SecretFields() []string { return nil }

func (e *SpeedTestExecutor) DefaultConfig() json.RawMessage {
	cfg := speedTestConfig{
		Provider:           SpeedTestProviderCloudflare,
		MinIntervalSeconds: speedTestDefaultMinIntervalSecs,
		MaxDurationSeconds: speedTestDefaultMaxDurationSecs,
		MaxBytes:           speedTestDefaultMaxBytes,
	}
	data, _ := json.Marshal(cfg)
	return data
}

func (e *SpeedTestExecutor) ConfigSchema() []ConfigField {
	return []ConfigField{
		{Name: "provider", Label: "SpeedTest Provider", Type: "select", Required: true,
			Options:  []string{"Ookla", "Cloudflare", "LibreSpeed"},
			Default:  "Cloudflare",
			HelpText: "Ookla uses the official speedtest CLI (no account needed); Cloudflare and LibreSpeed are measured natively over HTTP."},
		{Name: "server_url", Label: "Server URL", Type: "text",
			Placeholder: "https://speed.example.net",
			HelpText:    "Base URL of the test server. Required for LibreSpeed; optional for Cloudflare, which defaults to the public Cloudflare endpoint."},
		{Name: "server_id", Label: "Server ID", Type: "text",
			Placeholder: "12345",
			HelpText:    "Optional provider server id. Leave empty to let the provider choose a server."},
		{Name: "min_interval_seconds", Label: "Min interval (seconds)", Type: "number",
			Default:  strconv.Itoa(speedTestDefaultMinIntervalSecs),
			HelpText: "Bandwidth guard: the minimum gap between two tests. A test requested earlier is skipped, not queued. Use 1 to allow a test on every check."},
		{Name: "max_duration_seconds", Label: "Max duration (seconds)", Type: "number",
			Default:  strconv.Itoa(speedTestDefaultMaxDurationSecs),
			HelpText: "Bandwidth guard: the hard cap on one run. The measurement reports what was transferred within the cap."},
		{Name: "max_bytes", Label: "Max bytes per test", Type: "number",
			Default:  strconv.Itoa(speedTestDefaultMaxBytes),
			HelpText: "Bandwidth guard: the cap on bytes transferred per run, in each direction."},
	}
}

// ValidateConfig checks the configuration of a SpeedTest action.
func (e *SpeedTestExecutor) ValidateConfig(raw json.RawMessage) error {
	cfg, err := parseSpeedTestConfig(raw)
	if err != nil {
		return err
	}
	switch cfg.provider() {
	case SpeedTestProviderCloudflare, SpeedTestProviderOokla, SpeedTestProviderLibreSpeed:
	default:
		return fmt.Errorf("provider must be one of: Ookla, Cloudflare, LibreSpeed")
	}
	if cfg.ServerURL != "" {
		if err := validateSpeedTestURL(cfg.ServerURL); err != nil {
			return err
		}
	}
	if cfg.provider() == SpeedTestProviderLibreSpeed && cfg.ServerURL == "" {
		return fmt.Errorf("server_url is required for the LibreSpeed provider")
	}
	if cfg.MinIntervalSeconds < 0 || cfg.MaxDurationSeconds < 0 || cfg.MaxBytes < 0 {
		return fmt.Errorf("bandwidth guard values must not be negative")
	}
	return nil
}

// parseSpeedTestConfig decodes and normalizes a SpeedTest configuration.
func parseSpeedTestConfig(raw json.RawMessage) (speedTestConfig, error) {
	var cfg speedTestConfig
	if len(raw) == 0 {
		return cfg, fmt.Errorf("empty config")
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("invalid config: %w", err)
	}
	return cfg, nil
}

// validateSpeedTestURL checks that the configured server URL is a fetchable
// http(s) endpoint. The trust model matches the one already used for the
// WAN interface probe URLs: the server fetches operator-configured URLs.
func validateSpeedTestURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "http://") && !strings.HasPrefix(trimmed, "https://") {
		return fmt.Errorf("server_url must be an http:// or https:// URL")
	}
	rest := trimmed[strings.Index(trimmed, "://")+3:]
	if rest == "" || strings.ContainsAny(rest, " \t\r\n") {
		return fmt.Errorf("server_url is not a valid URL")
	}
	if strings.Contains(rest, "@") {
		return fmt.Errorf("server_url must not contain credentials")
	}
	return nil
}

// Execute runs the measurement synchronously. The dispatcher uses
// ExecuteAsync so a long test never blocks the WAN check loop; this method
// exists for the manual "run action" path.
func (e *SpeedTestExecutor) Execute(ctx context.Context, event IPEvent, raw json.RawMessage) error {
	_, err := e.ExecuteWithResult(ctx, event, raw)
	return err
}

// ExecuteWithResult runs the measurement synchronously and returns the
// measurement payload.
func (e *SpeedTestExecutor) ExecuteWithResult(ctx context.Context, event IPEvent, raw json.RawMessage) (json.RawMessage, error) {
	cfg, err := parseSpeedTestConfig(raw)
	if err != nil {
		return nil, err
	}
	res, err := e.measure(ctx, event, cfg)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(res)
	if err != nil {
		return nil, err
	}
	return payload, nil
}

// ExecuteAsync runs the measurement in the background and reports the
// outcome through done. The measurement must not outlive its own timeout,
// so the caller passes a context that survives the triggering check.
func (e *SpeedTestExecutor) ExecuteAsync(ctx context.Context, event IPEvent, raw json.RawMessage, done func(status, message, result string)) {
	go func() {
		cfg, err := parseSpeedTestConfig(raw)
		if err != nil {
			done("failed", err.Error(), "")
			return
		}
		if wait, ok := e.guardSkip(event.WANInterfaceID, cfg, event.Manual); ok {
			done("skipped", fmt.Sprintf("skipped: the previous test on this interface ran %s ago, the minimum interval is %s",
				wait.Round(time.Second), cfg.minInterval()), "")
			return
		}
		res, err := e.measure(ctx, event, cfg)
		if err != nil {
			done("failed", err.Error(), "")
			return
		}
		payload, err := json.Marshal(res)
		if err != nil {
			done("failed", "encoding result: "+err.Error(), "")
			return
		}
		done("success", res.Summary(), string(payload))
	}()
}

// guardSkip reports whether a test must be skipped because the previous one
// on the same WAN interface is still within the minimum interval. It also
// records the start of a permitted run, so the next automatic test waits for
// it. A forced run — one the operator triggered explicitly — bypasses the
// interval but still resets it.
func (e *SpeedTestExecutor) guardSkip(wanInterfaceID int64, cfg speedTestConfig, force bool) (time.Duration, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lastRuns == nil {
		e.lastRuns = map[int64]time.Time{}
	}
	if last, ok := e.lastRuns[wanInterfaceID]; ok {
		if elapsed := time.Since(last); elapsed < cfg.minInterval() && !force {
			return elapsed, true
		}
	}
	e.lastRuns[wanInterfaceID] = time.Now()
	return 0, false
}

// measure performs the measurement through the WAN interface's egress path.
func (e *SpeedTestExecutor) measure(ctx context.Context, event IPEvent, cfg speedTestConfig) (SpeedTestResult, error) {
	provider, err := speedTestProviderFor(cfg.provider())
	if err != nil {
		return SpeedTestResult{}, err
	}

	timeout := cfg.maxDuration()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// The HTTP client timeout is a safety net slightly above the run
	// deadline; the context deadline is what actually bounds the run.
	client, cleanup, err := buildEgressClient(event.Egress, e.baseClient, timeout+15*time.Second)
	if err != nil {
		return SpeedTestResult{}, fmt.Errorf("building egress client: %w", err)
	}
	defer cleanup()

	m, err := provider.Measure(ctx, client, cfg, event.Egress)
	if err != nil {
		return SpeedTestResult{}, err
	}

	res := SpeedTestResult{
		Provider:   cfg.provider(),
		Server:     m.Server,
		PingMs:     m.PingMs,
		MeasuredAt: time.Now().UTC().Format(time.RFC3339),
	}
	if m.DownloadSecs > 0 {
		res.DownloadMbps = float64(m.DownloadBytes) * 8 / m.DownloadSecs / 1e6
	}
	if m.UploadSecs > 0 {
		res.UploadMbps = float64(m.UploadBytes) * 8 / m.UploadSecs / 1e6
	}
	return res, nil
}
