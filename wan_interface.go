package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// soMark is Linux SO_MARK socket option value. Defined locally to avoid a
// dependency on golang.org/x/sys. Setting this on a socket tags its egress
// packets with an fwmark matched by `ip rule add fwmark ... lookup TBL`.
const soMark = 36

// WANInterface represents an IP detection WAN interface (input plugin).
type WANInterface struct {
	ID        int64              `json:"id"`
	Name      string             `json:"name"`
	Enabled   bool               `json:"enabled"`
	Schedule  string             `json:"schedule"`
	Timezone  string             `json:"timezone"`
	Config    WANInterfaceConfig `json:"config"`
	CreatedAt time.Time          `json:"created_at"`
	UpdatedAt time.Time          `json:"updated_at"`
}

// EgressConfig defines how IP detection traffic is routed.
type EgressConfig struct {
	Mode          string `json:"mode"`           // "default", "gateway", "proxy"
	InterfaceName string `json:"interface_name"` // for default/gateway modes
	SourceAddress string `json:"source_address"` // auto-detected or manual override
	Gateway       string `json:"gateway"`        // for gateway mode (PBR routing)
	ProxyURL      string `json:"proxy_url"`      // for proxy mode
}

// WANInterfaceConfig holds the detection configuration for a WAN interface.
type WANInterfaceConfig struct {
	ProbeURLs   []string     `json:"probe_urls"`
	Strategy    string       `json:"strategy"` // "fallback" or "single"
	TimeoutSecs int          `json:"timeout_seconds"`
	Egress      EgressConfig `json:"egress"`

	// StaleAfterSeconds: show a stale warning on the WAN card when the
	// last successful check is older than this. 0 = disabled (#15).
	StaleAfterSeconds int `json:"stale_after_seconds,omitempty"`

	// Deprecated: kept for backward-compat JSON loading
	BindInterface string `json:"bind_interface,omitempty"`
	BindAddress   string `json:"bind_address,omitempty"`
}

// MigrateEgress converts old BindInterface/BindAddress to EgressConfig.
func (c *WANInterfaceConfig) MigrateEgress() {
	if c.Egress.Mode != "" {
		return // already migrated
	}
	if c.BindInterface != "" || c.BindAddress != "" {
		c.Egress = EgressConfig{
			Mode:          "default",
			InterfaceName: c.BindInterface,
			SourceAddress: c.BindAddress,
		}
	} else {
		c.Egress = EgressConfig{Mode: "default"}
	}
}

// WANInterfaceState holds the runtime state for a WAN interface.
type WANInterfaceState struct {
	WANInterfaceID      int64     `json:"wan_interface_id"`
	LastObservedIP      string    `json:"last_observed_ip"`
	LastCheckAt         time.Time `json:"last_check_at"`
	LastSuccessAt       time.Time `json:"last_success_at"`
	LastStatus          string    `json:"last_status"` // ok, changed, failed
	ConsecutiveFailures int       `json:"consecutive_failures"`
	NextRunAt           time.Time `json:"next_run_at"`
	LastSummaryDate     string    `json:"last_summary_date"` // YYYY-MM-DD
	LastError           string    `json:"last_error"`
}

// DefaultWANInterfaceConfig returns sensible defaults for a new WAN interface.
func DefaultWANInterfaceConfig() WANInterfaceConfig {
	return WANInterfaceConfig{
		ProbeURLs: []string{
			"https://api.ipify.org",
			"https://checkip.amazonaws.com",
			"https://ifconfig.me/ip",
		},
		Strategy:    "fallback",
		TimeoutSecs: 10,
		Egress:      EgressConfig{Mode: "default"},
	}
}

// Client caches to avoid transport leaks.
var (
	clientsMu    sync.Mutex
	clientsCache = make(map[string]*http.Client)
)

// DetectIP probes the configured URLs to determine the current public IP.
// Dispatches to the correct egress mode: default, gateway, or proxy.
func DetectIP(ctx context.Context, cfg WANInterfaceConfig, baseClient *http.Client) (string, error) {
	if len(cfg.ProbeURLs) == 0 {
		return "", fmt.Errorf("no probe URLs configured")
	}

	cfg.MigrateEgress()

	timeout := time.Duration(cfg.TimeoutSecs) * time.Second
	if timeout == 0 {
		timeout = 10 * time.Second
	}

	client, cleanup, err := buildEgressClient(cfg.Egress, baseClient, timeout)
	if err != nil {
		return "", fmt.Errorf("building egress client: %w", err)
	}
	defer cleanup()

	urls := cfg.ProbeURLs
	if cfg.Strategy == "single" && len(urls) > 0 {
		urls = urls[:1] // only use the first URL
	}

	var attempts []probeAttempt
	for _, probeURL := range urls {
		ip, err := probeIP(ctx, client, probeURL, timeout)
		if err != nil {
			attempts = append(attempts, newProbeAttempt(probeURL, err))
			continue
		}
		return ip, nil
	}

	return "", formatProbeFailure(attempts)
}

// probeStage identifies where a single probe attempt failed. Transport stages
// mean no HTTP response was received at all (DNS/TCP/TLS/timeout), which
// points at the network/egress path; response stages mean the provider
// answered but the answer was unusable.
type probeStage string

const (
	stageDNS           probeStage = "dns"
	stageConnect       probeStage = "connect"
	stageTLS           probeStage = "tls"
	stageTimeout       probeStage = "timeout"
	stageHTTP          probeStage = "http"
	stageInvalidIP     probeStage = "invalid-response"
	stageRequestConfig probeStage = "request"
)

func (s probeStage) isTransport() bool {
	switch s {
	case stageDNS, stageConnect, stageTLS, stageTimeout:
		return true
	}
	return false
}

// probeAttempt records one failed probe URL, its failure stage and the error.
type probeAttempt struct {
	URL   string
	Stage probeStage
	Err   error
}

// probeError wraps an error with the stage where the probe failed so DetectIP
// can classify the failure without parsing error strings.
type probeError struct {
	stage probeStage
	err   error
}

func (e *probeError) Error() string { return e.err.Error() }
func (e *probeError) Unwrap() error { return e.err }

func newProbeAttempt(url string, err error) probeAttempt {
	stage := stageRequestConfig
	var pe *probeError
	if errors.As(err, &pe) {
		stage = pe.stage
	}
	return probeAttempt{URL: url, Stage: stage, Err: err}
}

// formatProbeFailure builds an error that includes every probe's failure and
// an overall diagnosis distinguishing a network-level outage (no probe got an
// HTTP response) from provider-level failures (providers answered unusably).
func formatProbeFailure(attempts []probeAttempt) error {
	if len(attempts) == 0 {
		return fmt.Errorf("all probes failed: no probe URLs attempted")
	}

	transport, config := 0, 0
	parts := make([]string, 0, len(attempts))
	errs := make([]error, 0, len(attempts))
	for _, a := range attempts {
		if a.Stage.isTransport() {
			transport++
		}
		if a.Stage == stageRequestConfig {
			config++
		}
		parts = append(parts, fmt.Sprintf("%s [%s]: %v", a.URL, a.Stage, a.Err))
		errs = append(errs, a.Err)
	}

	var diagnosis string
	switch {
	case transport == len(attempts):
		diagnosis = fmt.Sprintf("network-level failure: all %d probes failed before an HTTP response (DNS/TCP/TLS/egress unreachable)", len(attempts))
	case config == len(attempts):
		diagnosis = fmt.Sprintf("configuration failure: all %d probes had invalid URLs or request errors", len(attempts))
	case transport+config > 0:
		diagnosis = fmt.Sprintf("mixed failure: %d/%d probes failed at network level, %d/%d had request errors, the rest returned unusable HTTP responses", transport, len(attempts), config, len(attempts))
	default:
		diagnosis = fmt.Sprintf("provider-level failure: all %d probes received HTTP responses but none returned a valid IPv4", len(attempts))
	}

	return &probeFailureError{msg: fmt.Sprintf("all probes failed (%s): %s", diagnosis, strings.Join(parts, "; ")), errs: errs}
}

// probeFailureError preserves the underlying per-probe error chain (for
// errors.Is/As) while presenting the aggregated failure message.
type probeFailureError struct {
	msg  string
	errs []error
}

func (e *probeFailureError) Error() string { return e.msg }
func (e *probeFailureError) Unwrap() []error {
	return e.errs
}

// classifyTransportError maps a transport-level error (from client.Do or body
// read) to a probe stage. Order matters: an expired context deadline is
// reported as stageTimeout; a transport TLS handshake timeout error as stageTLS.
func classifyTransportError(err error) probeStage {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return stageDNS
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return stageTimeout
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "tls") || strings.Contains(msg, "x509") {
		return stageTLS
	}
	var resolveErr *probeResolveError
	if errors.As(err, &resolveErr) {
		return stageDNS
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return stageTimeout
	}
	if strings.Contains(msg, "timeout") {
		return stageTimeout
	}
	return stageConnect
}

// buildEgressClient returns an HTTP client configured for the egress mode and
// a cleanup function that releases idle connections when the client is
// per-call rather than cached.
func buildEgressClient(egress EgressConfig, baseClient *http.Client, timeout time.Duration) (*http.Client, func(), error) {
	noop := func() {}
	switch egress.Mode {
	case "proxy":
		if egress.ProxyURL == "" {
			return nil, nil, fmt.Errorf("proxy mode requires proxy_url")
		}
		// In proxy mode the proxy resolves the probe hostname remotely, so no
		// local DNS is involved.
		client, err := getProxyClient(egress.ProxyURL, timeout)
		return client, noop, err

	case "gateway":
		// Gateway mode: tag probe sockets with an fwmark matching the PBR rule
		// installed by the dispatcher. The same deterministic derivation is
		// used by both EnsureRoute and here so we don't need to plumb the
		// mark through config.
		if egress.InterfaceName == "" || egress.Gateway == "" {
			client, cleanup := newProbeClientFromBase(baseClient, timeout)
			return client, cleanup, nil
		}
		_, mark := DeriveMarkAndTable(egress.InterfaceName + "|" + egress.Gateway)
		client := getCachedClient(fmt.Sprintf("mark|%d|%s", mark, timeout), func() *http.Client {
			return buildClientWithMark(mark, timeout)
		})
		return client, noop, nil

	default: // "default" or ""
		if egress.InterfaceName != "" || egress.SourceAddress != "" {
			addr := egress.SourceAddress
			if addr == "" && egress.InterfaceName != "" {
				resolved, err := resolveSourceIP(egress.InterfaceName)
				if err != nil {
					return nil, nil, fmt.Errorf("default mode: interface %q not found or has no IPv4: %w", egress.InterfaceName, err)
				}
				addr = resolved
			}
			if addr != "" {
				client := getCachedClient("bind|"+addr+"|"+timeout.String(), func() *http.Client {
					return buildClientWithLocalAddr(addr, timeout)
				})
				return client, noop, nil
			}
		}
		client, cleanup := newProbeClientFromBase(baseClient, timeout)
		return client, cleanup, nil
	}
}

// --- DNS-independent probe resolution ---
//
// Probe DNS must not depend on the host's local resolver (Pi-hole, split-DNS,
// router DNS). A sinkholed answer (0.0.0.0/::) or broken local resolver would
// otherwise fail every probe even when the egress path is healthy. Probe
// hostnames are resolved via DNS-over-HTTPS endpoints addressed by IP literal
// first, then via the system resolver as a last resort; every answer is
// validated as a usable public IPv4 before use.

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type dohEndpoint struct {
	name       string
	dialAddr   string // IP:port dialed directly — no DNS needed
	serverName string // TLS SNI + HTTP Host
	buildURL   func(host string) string
}

var probeDoHEndpoints = []dohEndpoint{
	{
		name:       "alidns",
		dialAddr:   "223.5.5.5:443",
		serverName: "dns.alidns.com",
		buildURL: func(host string) string {
			return "https://dns.alidns.com/resolve?name=" + url.QueryEscape(host) + "&type=1"
		},
	},
	{
		name:       "dnspod",
		dialAddr:   "1.12.12.12:443",
		serverName: "doh.pub",
		buildURL: func(host string) string {
			return "https://doh.pub/dns-query?name=" + url.QueryEscape(host) + "&type=A"
		},
	},
	{
		name:       "cloudflare",
		dialAddr:   "1.1.1.1:443",
		serverName: "cloudflare-dns.com",
		buildURL: func(host string) string {
			return "https://cloudflare-dns.com/dns-query?name=" + url.QueryEscape(host) + "&type=A"
		},
	},
}

const (
	probeDNSCacheTTL = 5 * time.Minute
	dohTotalBudget   = 2 * time.Second // cap spent on DoH before system fallback
	dohQueryTimeout  = 4 * time.Second // per-query upper bound
)

type cachedProbeIP struct {
	ip      net.IP
	expires time.Time
}

var (
	probeDNSCacheMu sync.Mutex
	probeDNSCache   = make(map[string]cachedProbeIP)
)

func lookupCachedProbeIP(host string) net.IP {
	probeDNSCacheMu.Lock()
	defer probeDNSCacheMu.Unlock()
	e, ok := probeDNSCache[host]
	if !ok || time.Now().After(e.expires) {
		return nil
	}
	return e.ip
}

func cacheProbeIP(host string, ip net.IP) {
	probeDNSCacheMu.Lock()
	defer probeDNSCacheMu.Unlock()
	now := time.Now()
	// Bound cache size; probe hosts are few, but avoid unbounded growth if
	// custom probe URLs change over time.
	for k, e := range probeDNSCache {
		if now.After(e.expires) {
			delete(probeDNSCache, k)
		}
	}
	if _, exists := probeDNSCache[host]; !exists && len(probeDNSCache) >= 64 {
		for k := range probeDNSCache {
			delete(probeDNSCache, k)
			break
		}
	}
	probeDNSCache[host] = cachedProbeIP{ip: append(net.IP(nil), ip...), expires: now.Add(probeDNSCacheTTL)}
}

// isUsablePublicIPv4 rejects unspecified, loopback, private, link-local,
// multicast, broadcast and CGNAT answers — e.g. the 0.0.0.0 returned by DNS
// sinkholes / Pi-hole blocking mode.
func isUsablePublicIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4[0] == 0 || v4.Equal(net.IPv4bcast) {
		return false
	}
	if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 { // 100.64.0.0/10 CGNAT
		return false
	}
	return !v4.IsLoopback() && !v4.IsPrivate() && !v4.IsLinkLocalUnicast() &&
		!v4.IsLinkLocalMulticast() && !v4.IsMulticast() && !v4.IsUnspecified()
}

// resolveProbeHost resolves host to a usable public IPv4, trying IP-addressed
// DoH endpoints in parallel (bounded by dohTotalBudget) first and the system
// resolver last, so blocked/slow DoH cannot consume the whole probe timeout.
func resolveProbeHost(ctx context.Context, host string, baseDial dialFunc) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip, nil
	}
	if ip := lookupCachedProbeIP(host); ip != nil {
		return ip, nil
	}

	ip, errs := resolveViaDoH(ctx, host, baseDial)
	if ip != nil {
		cacheProbeIP(host, ip)
		return ip, nil
	}

	if ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host); err == nil {
		for _, ip := range ips {
			if isUsablePublicIPv4(ip) {
				cacheProbeIP(host, ip)
				return ip, nil
			}
		}
		errs = append(errs, "system: no usable public IPv4 in answer")
	} else {
		errs = append(errs, "system: "+err.Error())
	}
	var cause error
	if err := ctx.Err(); err != nil {
		cause = err
	}
	return nil, &probeResolveError{host: host, detail: strings.Join(errs, "; "), cause: cause}
}

// resolveViaDoH queries all DoH endpoints concurrently and returns the first
// usable public IPv4 within a bounded budget, or the collected error strings.
func resolveViaDoH(ctx context.Context, host string, baseDial dialFunc) (net.IP, []string) {
	budget := dohTotalBudget
	if dl, ok := ctx.Deadline(); ok {
		if third := time.Until(dl) / 3; third < budget {
			budget = third
		}
	}
	if budget < 100*time.Millisecond {
		budget = 100 * time.Millisecond
	}
	qctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	type dohResult struct {
		name string
		ip   net.IP
		err  error
	}
	ch := make(chan dohResult, len(probeDoHEndpoints))
	for _, ep := range probeDoHEndpoints {
		go func(ep dohEndpoint) {
			ip, err := queryDoH(qctx, ep, host, baseDial)
			ch <- dohResult{name: ep.name, ip: ip, err: err}
		}(ep)
	}

	var errs []string
	for range probeDoHEndpoints {
		select {
		case r := <-ch:
			if r.err == nil && r.ip != nil {
				cancel()
				return r.ip, nil
			}
			if r.err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", r.name, r.err))
			}
		case <-qctx.Done():
			errs = append(errs, "doh: "+qctx.Err().Error())
			return nil, errs
		}
	}
	return nil, errs
}

// probeResolveError marks a probe hostname resolution failure so it is
// classified as a DNS-stage failure (or timeout if the probe context expired).
type probeResolveError struct {
	host   string
	detail string
	cause  error
}

func (e *probeResolveError) Error() string {
	return fmt.Sprintf("resolving %s: %s", e.host, e.detail)
}

func (e *probeResolveError) Unwrap() error { return e.cause }

// queryDoH performs a single DoH JSON A query against an endpoint addressed by
// IP literal, preserving TLS verification via the endpoint's server name.
func queryDoH(ctx context.Context, ep dohEndpoint, host string, baseDial dialFunc) (net.IP, error) {
	qctx, cancel := context.WithTimeout(ctx, dohQueryTimeout)
	defer cancel()

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return baseDial(ctx, network, ep.dialAddr)
		},
		TLSClientConfig:     &tls.Config{ServerName: ep.serverName, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: dohQueryTimeout,
	}
	defer transport.CloseIdleConnections()

	req, err := http.NewRequestWithContext(qctx, http.MethodGet, ep.buildURL(host), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")

	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var payload struct {
		Status int `json:"Status"`
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decoding response: %w", err)
	}
	if payload.Status != 0 {
		return nil, fmt.Errorf("DNS status %d", payload.Status)
	}
	for _, ans := range payload.Answer {
		if ans.Type != 1 {
			continue
		}
		if ip := net.ParseIP(ans.Data); isUsablePublicIPv4(ip) {
			return ip, nil
		}
	}
	return nil, fmt.Errorf("no usable public IPv4 in answer")
}

// wrapProbeDial resolves non-literal hostnames via resolveProbeHost before
// dialing, leaving IP-literal targets untouched.
func wrapProbeDial(base dialFunc) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return base(ctx, network, addr)
		}
		if net.ParseIP(host) != nil {
			return base(ctx, network, addr)
		}
		ip, err := resolveProbeHost(ctx, host, base)
		if err != nil {
			return nil, err
		}
		return base(ctx, network, net.JoinHostPort(ip.String(), port))
	}
}

// newProbeClientFromBase clones baseClient's transport (when it is an
// *http.Transport) and installs DNS-independent probe dialing. The returned
// cleanup closes idle connections on the cloned transport.
func newProbeClientFromBase(baseClient *http.Client, timeout time.Duration) (*http.Client, func()) {
	if baseClient == nil {
		baseClient = &http.Client{}
	}
	noop := func() {}
	var tr *http.Transport
	switch t := baseClient.Transport.(type) {
	case *http.Transport:
		tr = t.Clone()
	case nil:
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			tr = dt.Clone()
		} else {
			tr = &http.Transport{}
		}
	default:
		// Unknown RoundTripper (e.g. test fake): leave it untouched.
		return baseClient, noop
	}

	var baseDial dialFunc
	switch {
	case tr.DialContext != nil:
		baseDial = tr.DialContext
	case tr.Dial != nil:
		d := tr.Dial
		baseDial = func(_ context.Context, network, addr string) (net.Conn, error) {
			return d(network, addr)
		}
	default:
		dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
		baseDial = dialer.DialContext
	}
	tr.DialContext = wrapProbeDial(baseDial)
	tr.Dial = nil
	// Clone() copies the base transport's ALPN NextProtos (which include "h2"
	// once it has been used), but installing a custom DialContext otherwise
	// makes http.Transport disable HTTP/2 — causing ALPN to negotiate h2 while
	// the client speaks HTTP/1.1 ("malformed HTTP response" SETTINGS bytes).
	// ForceAttemptHTTP2 keeps HTTP/2 auto-configuration on with the custom dialer.
	tr.ForceAttemptHTTP2 = true

	client := &http.Client{
		Transport:     tr,
		CheckRedirect: baseClient.CheckRedirect,
		Jar:           baseClient.Jar,
		Timeout:       baseClient.Timeout,
	}
	return client, tr.CloseIdleConnections
}

// probeIP fetches the public IP from a single URL.
func probeIP(ctx context.Context, client *http.Client, url string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", &probeError{stage: stageRequestConfig, err: fmt.Errorf("creating request: %w", err)}
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", &probeError{stage: classifyTransportError(err), err: fmt.Errorf("fetching: %w", err)}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", &probeError{stage: stageHTTP, err: fmt.Errorf("HTTP %d", resp.StatusCode)}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return "", &probeError{stage: classifyTransportError(err), err: fmt.Errorf("reading body: %w", err)}
	}

	ip := strings.TrimSpace(string(body))
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() == nil {
		return "", &probeError{stage: stageInvalidIP, err: fmt.Errorf("invalid IPv4: %q", ip)}
	}

	return ip, nil
}

// resolveSourceIP gets the first IPv4 address from a named network interface.
func resolveSourceIP(interfaceName string) (string, error) {
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return "", fmt.Errorf("interface %s not found: %w", interfaceName, err)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return "", fmt.Errorf("listing addresses for %s: %w", interfaceName, err)
	}
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.To4() != nil {
			return ipNet.IP.String(), nil
		}
	}
	return "", fmt.Errorf("no IPv4 address on interface %s", interfaceName)
}

// getCachedClient returns a cached client or creates one using the factory.
func getCachedClient(key string, factory func() *http.Client) *http.Client {
	clientsMu.Lock()
	defer clientsMu.Unlock()
	if c, ok := clientsCache[key]; ok {
		return c
	}
	c := factory()
	clientsCache[key] = c
	return c
}

// getProxyClient returns a cached HTTP client configured with the given proxy.
func getProxyClient(proxyURLStr string, timeout time.Duration) (*http.Client, error) {
	proxyURL, err := url.Parse(proxyURLStr)
	if err != nil || proxyURL.Scheme == "" || proxyURL.Host == "" {
		return nil, fmt.Errorf("invalid proxy URL: %q", proxyURLStr)
	}
	key := "proxy|" + proxyURLStr + "|" + timeout.String()
	return getCachedClient(key, func() *http.Client {
		transport := &http.Transport{
			Proxy:                 http.ProxyURL(proxyURL),
			MaxIdleConns:          10,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
		return &http.Client{Transport: transport, Timeout: timeout}
	}), nil
}

// buildClientWithMark creates an HTTP client that tags each outbound
// connection with the given fwmark (via SO_MARK). Requires CAP_NET_ADMIN.
// Traffic is then routed by the PBR rule `ip rule fwmark MARK lookup TBL`.
func buildClientWithMark(mark uint32, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			ctrlErr := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soMark, int(mark))
			})
			if ctrlErr != nil {
				return ctrlErr
			}
			return sockErr
		},
	}
	transport := &http.Transport{
		DialContext:           wrapProbeDial(dialer.DialContext),
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{Transport: transport, Timeout: timeout}
}

// buildClientWithLocalAddr creates an HTTP client bound to a specific source IP.
func buildClientWithLocalAddr(addr string, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{
		Timeout:   timeout,
		LocalAddr: &net.TCPAddr{IP: net.ParseIP(addr)},
	}
	transport := &http.Transport{
		DialContext:           wrapProbeDial(dialer.DialContext),
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{Transport: transport, Timeout: timeout}
}

// --- IP classification (#13) ---

// cgnatNet is the RFC 6598 shared address space used by Carrier-Grade NAT.
// An observed WAN IP inside this range means the user is behind a CGNAT
// provider and inbound connections probably will not work even though DNS
// updates succeed.
var cgnatNet = mustCIDR("100.64.0.0/10")

// privateNets are RFC 1918 ranges. A "WAN IP" inside them means the
// detection probe came back with a LAN address — egress routing is
// misconfigured or an internal reverse proxy is answering the probe.
var privateNets = []*net.IPNet{
	mustCIDR("10.0.0.0/8"),
	mustCIDR("172.16.0.0/12"),
	mustCIDR("192.168.0.0/16"),
}

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic("bad CIDR constant: " + s)
	}
	return n
}

// IPAdvisory classifies an observed IP and returns a short warning string
// when the address is CGNAT, RFC 1918, loopback, or invalid. Empty string
// means a normal public IP.
func IPAdvisory(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return ""
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return ""
	}
	if ip4.IsLoopback() {
		return "Loopback address — the probe returned 127.x.x.x; egress is broken."
	}
	if cgnatNet.Contains(ip4) {
		return "CGNAT address (100.64.0.0/10) — your ISP shares this IP with other subscribers. DNS updates succeed but inbound connections will not work."
	}
	for _, n := range privateNets {
		if n.Contains(ip4) {
			return "Private RFC 1918 address — the probe returned a LAN IP, not a public IP. Check egress routing (proxy/gateway/interface binding)."
		}
	}
	return ""
}

// --- Schedule helpers: simplified dropdown (value, unit) ↔ cron ---

// SupportedScheduleUnits lists the unit options the form exposes.
var SupportedScheduleUnits = []string{"minutes", "hours", "days"}

// ScheduleFromSimple builds a cron expression for "every N <unit>".
// Accepts minutes, hours, or days. Returns an error on unsupported unit or
// out-of-range value.
func ScheduleFromSimple(value int, unit string) (string, error) {
	if value < 1 {
		return "", fmt.Errorf("interval must be >= 1")
	}
	switch unit {
	case "minutes":
		if value > 59 {
			return "", fmt.Errorf("minutes must be 1-59")
		}
		return fmt.Sprintf("*/%d * * * *", value), nil
	case "hours":
		if value > 23 {
			return "", fmt.Errorf("hours must be 1-23")
		}
		return fmt.Sprintf("0 */%d * * *", value), nil
	case "days":
		if value > 31 {
			return "", fmt.Errorf("days must be 1-31")
		}
		return fmt.Sprintf("0 0 */%d * *", value), nil
	}
	return "", fmt.Errorf("unsupported unit %q", unit)
}

// ParseSimpleSchedule tries to recognize a cron expression produced by
// ScheduleFromSimple. Returns (value, unit, ok). Value ranges must match
// ScheduleFromSimple's limits (minutes 1-59, hours 1-23, days 1-31) so that
// what Parse accepts, Save-with-same-value always round-trips successfully.
// Callers that need to show a custom cron fall back to raw editing when
// ok=false.
func ParseSimpleSchedule(cron string) (int, string, bool) {
	cron = strings.TrimSpace(cron)
	patterns := []struct {
		re    *regexp.Regexp
		unit  string
		upper int
	}{
		{regexp.MustCompile(`^\*/(\d+) \* \* \* \*$`), "minutes", 59},
		{regexp.MustCompile(`^0 \*/(\d+) \* \* \*$`), "hours", 23},
		{regexp.MustCompile(`^0 0 \*/(\d+) \* \*$`), "days", 31},
	}
	for _, p := range patterns {
		if m := p.re.FindStringSubmatch(cron); m != nil {
			if v, err := strconv.Atoi(m[1]); err == nil && v >= 1 && v <= p.upper {
				return v, p.unit, true
			}
		}
	}
	return 0, "", false
}
