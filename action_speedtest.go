package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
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
	servers    *speedTestServerCache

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
		servers:    newSpeedTestServerCache(),
		lastRuns:   map[int64]time.Time{},
	}
}

// Servers returns the test servers a provider offers. The list is fetched
// on demand and cached; a fetch failure yields an empty list, which leaves
// the form with the "choose automatically" option only.
func (e *SpeedTestExecutor) Servers(ctx context.Context, provider string) []SpeedTestServer {
	if provider == SpeedTestProviderCloudflare {
		return nil
	}
	return e.servers.list(ctx, e.baseClient, provider)
}

// RefreshServers refreshes the cached server lists in the background. It is
// called at startup so the first form render already has a list.
func (e *SpeedTestExecutor) RefreshServers(ctx context.Context) {
	for _, provider := range []string{SpeedTestProviderOokla, SpeedTestProviderLibreSpeed} {
		go func(p string) {
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			e.Servers(ctx, p)
		}(provider)
	}
}

// CustomFormTemplate returns the partial that renders the SpeedTest form.
// The server pickers depend on the selected provider, so they cannot be
// expressed as static schema fields.
func (e *SpeedTestExecutor) CustomFormTemplate() string { return "speedtest-fields" }

// speedTestServerOption is one entry of a server picker.
type speedTestServerOption struct {
	Value string
	Label string
}

// PrepareFormView injects the server list of the selected provider into the
// form values, so the pickers can offer the provider's servers.
func (e *SpeedTestExecutor) PrepareFormView(values map[string]interface{}) map[string]interface{} {
	if values == nil {
		values = map[string]interface{}{}
	}
	provider := speedTestFormProvider(values["provider"])
	serverID := speedTestFormString(values["server_id"])
	serverURL := speedTestFormString(values["server_url"])

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	view := e.formValues(ctx, provider, serverID, serverURL)
	// Keep the guard fields, which the form renders from the raw config,
	// falling back to the preferred defaults.
	for key, fallback := range map[string]string{
		"min_interval_seconds": strconv.Itoa(speedTestDefaultMinIntervalSecs),
		"max_duration_seconds": strconv.Itoa(speedTestDefaultMaxDurationSecs),
		"max_bytes":            strconv.Itoa(speedTestDefaultMaxBytes),
	} {
		if v, ok := values[key]; ok && speedTestFormString(v) != "" {
			view[key] = v
			continue
		}
		view[key] = fallback
	}
	return view
}

// formValues builds the data the SpeedTest form renders: the provider's
// server list and the options of the two server pickers.
func (e *SpeedTestExecutor) formValues(ctx context.Context, provider, serverID, serverURL string) map[string]interface{} {
	servers := e.Servers(ctx, provider)

	idOptions := []speedTestServerOption{{Value: "", Label: "Choose automatically"}}
	urlOptions := []speedTestServerOption{{Value: "", Label: "Choose automatically"}}
	listed := false
	for _, s := range servers {
		idOptions = append(idOptions, speedTestServerOption{Value: s.ID, Label: s.Label()})
		if target := s.Target(); target != "" {
			urlOptions = append(urlOptions, speedTestServerOption{Value: target, Label: s.Label()})
			if target == serverURL {
				listed = true
			}
		}
	}

	// A stored URL that is not in the list stays selectable, and is offered
	// as the custom URL so it is not lost on save.
	custom := ""
	if serverURL != "" && !listed {
		urlOptions = append(urlOptions, speedTestServerOption{Value: serverURL, Label: serverURL + " (custom)"})
		custom = serverURL
	}

	return map[string]interface{}{
		"provider":           provider,
		"servers":            servers,
		"server_id":          serverID,
		"server_url":         serverURL,
		"server_url_custom":  custom,
		"server_id_options":  idOptions,
		"server_url_options": urlOptions,
	}
}

// speedTestFormProvider normalizes the provider value of a form.
func speedTestFormProvider(value interface{}) string {
	provider := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", value)))
	switch provider {
	case SpeedTestProviderOokla, SpeedTestProviderLibreSpeed, SpeedTestProviderCloudflare:
		return provider
	default:
		return SpeedTestProviderCloudflare
	}
}

// speedTestFormString reads a string value from the form values.
func speedTestFormString(value interface{}) string {
	if s, ok := value.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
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

// resolveTarget works out which test server a measurement runs against.
//
// An explicit server URL wins over a server id. A server id is resolved
// against the provider's server list, which is also where a LibreSpeed
// server's endpoint paths come from. With neither selected the provider
// picks the server itself.
func (e *SpeedTestExecutor) resolveTarget(ctx context.Context, cfg speedTestConfig, egress EgressConfig) (speedTestTarget, error) {
	target := speedTestTarget{}
	provider := cfg.provider()

	if url := strings.TrimSpace(cfg.ServerURL); url != "" {
		if provider == SpeedTestProviderOokla {
			// The Ookla picker stores the host:port of the server.
			target.Host = url
			return target, nil
		}
		target.URL = url
		// A server picked from the list keeps its own endpoint paths,
		// which differ per server.
		if srv, ok := e.servers.findByTarget(e.Servers(ctx, provider), url); ok {
			target.DownloadPath = srv.DownloadPath
			target.UploadPath = srv.UploadPath
			target.PingPath = srv.PingPath
		}
		return target, nil
	}

	servers := e.Servers(ctx, provider)

	if id := strings.TrimSpace(cfg.ServerID); id != "" {
		target.ServerID = id
		srv, ok := e.servers.find(servers, id)
		if !ok {
			if provider == SpeedTestProviderOokla {
				// The CLI can address an unknown server id on its own.
				return target, nil
			}
			return target, fmt.Errorf("server id %q is not in the %s server list — pick a server from the list or enter its URL", id, provider)
		}
		if provider == SpeedTestProviderOokla {
			target.Host = srv.Host
			return target, nil
		}
		target.URL = srv.URL
		target.DownloadPath = srv.DownloadPath
		target.UploadPath = srv.UploadPath
		target.PingPath = srv.PingPath
		return target, nil
	}

	// Nothing selected: the provider picks. The Ookla CLI does that on its
	// own; LibreSpeed has no such logic, so the fastest of the listed
	// servers is used, the way librespeed-cli picks one.
	if provider == SpeedTestProviderLibreSpeed && len(servers) > 0 {
		srv := e.pickFastestLibreServer(ctx, servers, egress)
		target.ServerID = srv.ID
		target.URL = srv.URL
		target.DownloadPath = srv.DownloadPath
		target.UploadPath = srv.UploadPath
		target.PingPath = srv.PingPath
	}
	return target, nil
}

// pickFastestLibreServer probes the first servers of the list and returns
// the one with the lowest latency. The list is ordered by name, not by
// distance, so the first entry is not necessarily a good choice.
func (e *SpeedTestExecutor) pickFastestLibreServer(ctx context.Context, servers []SpeedTestServer, egress EgressConfig) SpeedTestServer {
	const (
		candidates   = 5
		probeTimeout = 2 * time.Second
	)

	type result struct {
		server  SpeedTestServer
		latency time.Duration
	}
	results := make(chan result, candidates)

	var wg sync.WaitGroup
	for i := 0; i < len(servers) && i < candidates; i++ {
		srv := servers[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			client, cleanup, err := buildEgressClient(egress, e.baseClient, probeTimeout)
			if err != nil {
				return
			}
			defer cleanup()
			path := firstNonEmpty(srv.PingPath, "empty.php")
			latency, err := measurePing(probeCtx, client, srv.URL+"/"+path, 1)
			if err != nil {
				return
			}
			results <- result{server: srv, latency: time.Duration(latency * float64(time.Millisecond))}
		}()
	}
	wg.Wait()
	close(results)

	best := servers[0]
	bestLatency := time.Duration(0)
	found := false
	for r := range results {
		if !found || r.latency < bestLatency {
			best = r.server
			bestLatency = r.latency
			found = true
		}
	}
	return best
}

// ParseForm builds the SpeedTest config from the submitted form. The server
// pickers are dropdowns, but an operator may still point the action at
// their own server, so a free-text URL is accepted next to them.
func (e *SpeedTestExecutor) ParseForm(values url.Values) (json.RawMessage, error) {
	serverURL := strings.TrimSpace(values.Get("config_server_url"))
	if serverURL == "" {
		serverURL = strings.TrimSpace(values.Get("config_server_url_custom"))
	}
	cfg := map[string]interface{}{
		"provider":             values.Get("config_provider"),
		"server_url":           serverURL,
		"server_id":            strings.TrimSpace(values.Get("config_server_id")),
		"min_interval_seconds": values.Get("config_min_interval_seconds"),
		"max_duration_seconds": values.Get("config_max_duration_seconds"),
		"max_bytes":            values.Get("config_max_bytes"),
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("building speedtest config: %w", err)
	}
	return data, nil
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

	target, err := e.resolveTarget(ctx, cfg, event.Egress)
	if err != nil {
		return SpeedTestResult{}, err
	}

	// The HTTP client timeout is a safety net slightly above the run
	// deadline; the context deadline is what actually bounds the run.
	client, cleanup, err := buildEgressClient(event.Egress, e.baseClient, timeout+15*time.Second)
	if err != nil {
		return SpeedTestResult{}, fmt.Errorf("building egress client: %w", err)
	}
	defer cleanup()

	m, err := provider.Measure(ctx, client, cfg, event.Egress, target)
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
