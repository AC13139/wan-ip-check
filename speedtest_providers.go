package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// speedTestMeasurement holds the raw numbers a provider reports. Transfer
// speeds are derived from the byte counts and the elapsed seconds.
type speedTestMeasurement struct {
	Server        string
	PingMs        float64
	DownloadBytes int64
	DownloadSecs  float64
	UploadBytes   int64
	UploadSecs    float64
}

// speedTestTarget is the resolved test server a measurement runs against.
// An empty field means the provider picks the server itself.
type speedTestTarget struct {
	// ServerID is the provider's server id.
	ServerID string
	// URL is the base URL of the test server.
	URL string
	// Host is the Ookla host:port of the test server.
	Host string
	// DownloadPath, UploadPath and PingPath are the LibreSpeed endpoint
	// paths, which differ per server.
	DownloadPath string
	UploadPath   string
	PingPath     string
}

// speedTestProvider runs a measurement through an HTTP client that is
// already bound to the WAN interface's egress path.
type speedTestProvider interface {
	// Measure runs the test and returns the raw measurements.
	Measure(ctx context.Context, client *http.Client, cfg speedTestConfig, egress EgressConfig, target speedTestTarget) (speedTestMeasurement, error)
}

// speedTestProviderFor returns the provider implementation for a provider id.
func speedTestProviderFor(provider string) (speedTestProvider, error) {
	switch provider {
	case SpeedTestProviderCloudflare:
		return &cloudflareProvider{}, nil
	case SpeedTestProviderLibreSpeed:
		return &libreSpeedProvider{}, nil
	case SpeedTestProviderOokla:
		return &ooklaProvider{}, nil
	default:
		return nil, fmt.Errorf("unknown speedtest provider %q", provider)
	}
}

// --- shared helpers ---

// speedTestPingSamples is the number of latency probes taken per run. The
// minimum is reported, matching the convention used by myspeed and the
// Ookla CLI.
const speedTestPingSamples = 3

// measurePing performs n latency probes against url and returns the lowest
// observed round-trip time in milliseconds.
func measurePing(ctx context.Context, client *http.Client, url string, n int) (float64, error) {
	best := 0.0
	for i := 0; i < n; i++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return 0, err
		}
		start := time.Now()
		// The URL comes from the operator-configured action config, the same
		// trust model the WAN interface probe URLs already use.
		// codeql[go/request-forgery]
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		// Drain a small amount so the connection can be reused, then close.
		_, _ = io.CopyN(io.Discard, resp.Body, 4096)
		resp.Body.Close()
		elapsed := float64(time.Since(start).Microseconds()) / 1000
		if best == 0 || elapsed < best {
			best = elapsed
		}
	}
	return best, nil
}

// downloadStream fetches url and reads at most limit bytes, returning the
// number of bytes read.
func downloadStream(ctx context.Context, client *http.Client, url string, limit int64) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("unexpected status %s", resp.Status)
	}
	n, err := io.CopyN(io.Discard, resp.Body, limit)
	if err != nil && err != io.EOF && ctx.Err() == nil {
		return n, fmt.Errorf("download failed: %w", err)
	}
	return n, nil
}

// downloadChunked transfers up to maxBytes in chunks of chunkSize, using
// urlFor to build the URL for each chunk. Providers cap how much they serve
// per request — Cloudflare's public endpoint answers 403 above roughly
// 100 MB — so a single large request is not an option. The returned
// elapsed time covers the whole transfer, so the derived throughput is the
// sustained rate across chunks.
func downloadChunked(ctx context.Context, client *http.Client, urlFor func(chunk int64) string,
	maxBytes, chunkSize int64) (int64, float64, error) {
	start := time.Now()
	var total int64
	for total < maxBytes {
		chunk := chunkSize
		if remaining := maxBytes - total; remaining < chunk {
			chunk = remaining
		}
		n, err := downloadStream(ctx, client, urlFor(chunk), chunk)
		total += n
		if err != nil {
			if ctx.Err() != nil && total > 0 {
				break // the deadline cut the transfer short
			}
			return total, time.Since(start).Seconds(), err
		}
		if n == 0 {
			break
		}
	}
	if total == 0 {
		return 0, time.Since(start).Seconds(), fmt.Errorf("download transferred no bytes")
	}
	return total, time.Since(start).Seconds(), nil
}

// uploadStream posts maxBytes to url and returns the number of bytes sent
// and the elapsed seconds. A run that hits the deadline mid-upload still
// reports what was transferred: the bytes sent so far yield a valid rate.
func uploadStream(ctx context.Context, client *http.Client, url string, maxBytes int64) (int64, float64, error) {
	body := &countingReader{r: io.LimitReader(zeroReader{}, maxBytes)}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, body)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.ContentLength = maxBytes
	start := time.Now()
	// The URL comes from the operator-configured action config, the same
	// trust model the WAN interface probe URLs already use.
	// codeql[go/request-forgery]
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil && body.n > 0 {
			return body.n, time.Since(start).Seconds(), nil
		}
		return 0, 0, err
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	elapsed := time.Since(start).Seconds()
	if body.n == 0 {
		return 0, 0, fmt.Errorf("upload transferred no bytes")
	}
	return body.n, elapsed, nil
}

// zeroReader yields an endless stream of zero bytes.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

// countingReader counts the bytes read from the wrapped reader.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// firstNonEmpty returns the first non-empty string of its arguments.
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// --- Cloudflare ---

// cloudflareProvider measures against Cloudflare's public speed-test
// endpoints. No external binary and no credentials are required.
type cloudflareProvider struct{}

// cloudflareDefaultBase is Cloudflare's public speed-test host.
const cloudflareDefaultBase = "https://speed.cloudflare.com"

// cloudflareChunkBytes is the size of a single download request. The
// public endpoint refuses requests above roughly 100 MB with HTTP 403, so
// the transfer is split into chunks well below that limit.
const cloudflareChunkBytes = 25 * 1024 * 1024

func (p *cloudflareProvider) Measure(ctx context.Context, client *http.Client, cfg speedTestConfig, egress EgressConfig, target speedTestTarget) (speedTestMeasurement, error) {
	base := strings.TrimRight(strings.TrimSpace(target.URL), "/")
	if base == "" {
		base = cloudflareDefaultBase
	}
	upURL := base + "/__up"

	ping, err := measurePing(ctx, client, base+"/__down?bytes=0", speedTestPingSamples)
	if err != nil {
		return speedTestMeasurement{}, fmt.Errorf("ping failed: %w", err)
	}
	downBytes, downSecs, err := downloadChunked(ctx, client, func(chunk int64) string {
		return base + "/__down?bytes=" + strconv.FormatInt(chunk, 10)
	}, cfg.maxBytes(), cloudflareChunkBytes)
	if err != nil {
		return speedTestMeasurement{}, fmt.Errorf("download failed: %w", err)
	}
	upBytes, upSecs, err := uploadStream(ctx, client, upURL, cfg.maxBytes())
	if err != nil {
		return speedTestMeasurement{}, fmt.Errorf("upload failed: %w", err)
	}
	return speedTestMeasurement{
		Server:        base,
		PingMs:        ping,
		DownloadBytes: downBytes,
		DownloadSecs:  downSecs,
		UploadBytes:   upBytes,
		UploadSecs:    upSecs,
	}, nil
}

// --- LibreSpeed ---

// libreSpeedProvider measures against a LibreSpeed server over its plain
// HTTP protocol (the same one librespeed-cli speaks).
type libreSpeedProvider struct{}

// libreChunkBytes is the size of a single download request. The
// librespeed-cli splits its download into chunks of this size too.
const libreChunkBytes = 10 * 1024 * 1024

func (p *libreSpeedProvider) Measure(ctx context.Context, client *http.Client, cfg speedTestConfig, egress EgressConfig, target speedTestTarget) (speedTestMeasurement, error) {
	base := strings.TrimRight(strings.TrimSpace(target.URL), "/")
	if base == "" {
		return speedTestMeasurement{}, fmt.Errorf("no LibreSpeed server selected and the server list is unavailable")
	}

	// The endpoint paths differ per server; the defaults match a plain
	// LibreSpeed instance.
	pingPath := firstNonEmpty(target.PingPath, "empty.php")
	downloadPath := firstNonEmpty(target.DownloadPath, "garbage.php")
	uploadPath := firstNonEmpty(target.UploadPath, "empty.php")

	ping, err := measurePing(ctx, client, base+"/"+pingPath, speedTestPingSamples)
	if err != nil {
		return speedTestMeasurement{}, fmt.Errorf("ping failed: %w", err)
	}
	downBytes, downSecs, err := downloadChunked(ctx, client, func(chunk int64) string {
		return fmt.Sprintf("%s/%s?bytes=%d&ckSize=4&r=%d", base, downloadPath, chunk, rand.Int63())
	}, cfg.maxBytes(), libreChunkBytes)
	if err != nil {
		return speedTestMeasurement{}, fmt.Errorf("download failed: %w", err)
	}
	upBytes, upSecs, err := uploadStream(ctx, client, base+"/"+uploadPath, cfg.maxBytes())
	if err != nil {
		return speedTestMeasurement{}, fmt.Errorf("upload failed: %w", err)
	}
	return speedTestMeasurement{
		Server:        base,
		PingMs:        ping,
		DownloadBytes: downBytes,
		DownloadSecs:  downSecs,
		UploadBytes:   upBytes,
		UploadSecs:    upSecs,
	}, nil
}

// --- Ookla ---

// ooklaProvider shells out to the official Ookla speedtest CLI. The CLI
// needs no account, key or licence from the end user — it talks to
// speedtest.net's public server list on its own. This mirrors how
// gnmyt/myspeed integrates Ookla.
type ooklaProvider struct{}

// ooklaCLIName is the binary name looked up on PATH.
const ooklaCLIName = "speedtest"

// ooklaResult is the JSON document the CLI prints with --format=json.
type ooklaResult struct {
	Ping struct {
		Latency float64 `json:"latency"`
	} `json:"ping"`
	Download struct {
		Bandwidth float64 `json:"bandwidth"`
	} `json:"download"`
	Upload struct {
		Bandwidth float64 `json:"bandwidth"`
	} `json:"upload"`
	Server struct {
		ID   string `json:"id"`
		Host string `json:"host"`
		Name string `json:"name"`
	} `json:"server"`
	Error string `json:"error"`
}

func (p *ooklaProvider) Measure(ctx context.Context, client *http.Client, cfg speedTestConfig, egress EgressConfig, target speedTestTarget) (speedTestMeasurement, error) {
	// The CLI opens its own sockets, so it cannot carry the fwmark this
	// app uses for policy-based routing. A gateway-mode (PBR) WAN can
	// therefore not be measured this way — refuse rather than report a
	// number taken from the wrong path.
	if egress.Mode == "gateway" {
		return speedTestMeasurement{}, fmt.Errorf(
			"the Ookla provider cannot measure a policy-routed (gateway mode) WAN: the speedtest CLI's sockets cannot carry the routing mark. Use the Cloudflare or LibreSpeed provider for this interface")
	}

	binary, err := exec.LookPath(ooklaCLIName)
	if err != nil {
		return speedTestMeasurement{}, fmt.Errorf(
			"the Ookla provider needs the official speedtest CLI on PATH: install it in the container image or use the Cloudflare or LibreSpeed provider instead (%w)", err)
	}

	args := []string{"--accept-license", "--accept-gdpr", "--format=json"}
	if target.ServerID != "" {
		args = append(args, "--server-id="+target.ServerID)
	}
	if target.Host != "" {
		args = append(args, "--host="+target.Host)
	}
	args = append(args, ooklaBindArgs(egress)...)

	cmd := exec.CommandContext(ctx, binary, args...)
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return speedTestMeasurement{}, fmt.Errorf("ookla speedtest timed out: %w", ctx.Err())
		}
		return speedTestMeasurement{}, fmt.Errorf("ookla speedtest failed: %w", err)
	}

	var res ooklaResult
	if err := json.Unmarshal(out, &res); err != nil {
		return speedTestMeasurement{}, fmt.Errorf("parsing ookla output: %w", err)
	}
	if res.Error != "" {
		return speedTestMeasurement{}, fmt.Errorf("ookla speedtest error: %s", res.Error)
	}

	server := res.Server.Host
	if server == "" {
		server = res.Server.Name
	}
	return speedTestMeasurement{
		Server: server,
		PingMs: res.Ping.Latency,
		// The CLI reports bits per second; the shared conversion works in
		// bytes and seconds.
		DownloadBytes: int64(res.Download.Bandwidth / 8),
		DownloadSecs:  1,
		UploadBytes:   int64(res.Upload.Bandwidth / 8),
		UploadSecs:    1,
	}, nil
}

// ooklaBindArgs returns the CLI flags that keep the test on the WAN
// interface's link.
func ooklaBindArgs(egress EgressConfig) []string {
	if egress.SourceAddress != "" {
		return []string{"--ip=" + egress.SourceAddress}
	}
	if egress.InterfaceName != "" {
		return []string{"--interface=" + egress.InterfaceName}
	}
	return nil
}
