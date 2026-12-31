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

// Server lists are fetched from the same public sources gnmyt/myspeed uses:
// the Ookla server list behind speedtest.net and the community list of
// LibreSpeed instances.
const (
	ooklaServerListURL      = "https://www.speedtest.net/api/js/servers?limit=20"
	libreSpeedServerListURL = "https://librespeed.org/backend-servers/servers.php"
)

// speedTestServerTTL is how long a fetched server list stays fresh.
const speedTestServerTTL = 12 * time.Hour

// SpeedTestServer describes one test server offered by a provider.
type SpeedTestServer struct {
	// ID is the provider's server identifier (an Ookla server id, a
	// LibreSpeed server id).
	ID string `json:"id"`
	// Name is the server's display name or location.
	Name string `json:"name,omitempty"`
	// Sponsor is the operator of the server.
	Sponsor string `json:"sponsor,omitempty"`
	// Country is the server's country.
	Country string `json:"country,omitempty"`
	// Host is the Ookla host:port of the server.
	Host string `json:"host,omitempty"`
	// URL is the base URL of a LibreSpeed server.
	URL string `json:"url,omitempty"`
	// Distance is the distance in kilometres, as reported by the provider.
	Distance float64 `json:"distance,omitempty"`

	// LibreSpeed endpoint paths, which differ per server.
	DownloadPath string `json:"download_path,omitempty"`
	UploadPath   string `json:"upload_path,omitempty"`
	PingPath     string `json:"ping_path,omitempty"`
}

// Target returns the value the server URL picker stores for this server:
// the base URL of a LibreSpeed server, the host:port of an Ookla server.
func (s SpeedTestServer) Target() string {
	if s.URL != "" {
		return s.URL
	}
	return s.Host
}

// Label renders the server as "Sponsor — Location", the form myspeed uses.
func (s SpeedTestServer) Label() string {
	location := strings.TrimSpace(s.Name)
	if country := strings.TrimSpace(s.Country); country != "" && !strings.Contains(location, country) {
		if location != "" {
			location += ", "
		}
		location += country
	}
	sponsor := strings.TrimSpace(s.Sponsor)
	// The server name often carries the sponsor already ("Amsterdam (Clouvider)").
	if sponsor != "" && location != "" && strings.Contains(location, sponsor) {
		return location
	}
	switch {
	case sponsor != "" && location != "":
		return sponsor + " — " + location
	case sponsor != "":
		return sponsor
	case location != "":
		return location
	default:
		return s.ID
	}
}

// ooklaServerRow is one row of the speedtest.net server list.
type ooklaServerRow struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Sponsor  string  `json:"sponsor"`
	Country  string  `json:"country"`
	Host     string  `json:"host"`
	Distance float64 `json:"distance"`
}

// libreSpeedServerRow is one row of the LibreSpeed community server list.
type libreSpeedServerRow struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	Server   string `json:"server"`
	Sponsor  string `json:"sponsorName"`
	Country  string `json:"country"`
	Download string `json:"dlURL"`
	Upload   string `json:"ulURL"`
	Ping     string `json:"pingURL"`
}

// speedTestServerCache holds the fetched server lists per provider.
type speedTestServerCache struct {
	mu        sync.Mutex
	servers   map[string][]SpeedTestServer
	fetchedAt map[string]time.Time
}

// newSpeedTestServerCache creates an empty cache.
func newSpeedTestServerCache() *speedTestServerCache {
	return &speedTestServerCache{
		servers:   map[string][]SpeedTestServer{},
		fetchedAt: map[string]time.Time{},
	}
}

// list returns the cached servers of a provider, refreshing the cache when
// it is empty or stale. A fetch failure keeps the previous list, so a
// temporary outage does not empty the dropdown.
func (c *speedTestServerCache) list(ctx context.Context, client *http.Client, provider string) []SpeedTestServer {
	c.mu.Lock()
	servers, ok := c.servers[provider]
	fetchedAt := c.fetchedAt[provider]
	c.mu.Unlock()

	if ok && time.Since(fetchedAt) < speedTestServerTTL {
		return servers
	}

	fresh, err := fetchSpeedTestServers(ctx, client, provider)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		// Keep whatever we had; the dropdown still works with a stale list.
		c.fetchedAt[provider] = time.Now()
		return c.servers[provider]
	}
	c.servers[provider] = fresh
	c.fetchedAt[provider] = time.Now()
	return fresh
}

// find returns the server with the given id, if the provider's list has it.
func (c *speedTestServerCache) find(servers []SpeedTestServer, id string) (SpeedTestServer, bool) {
	for _, s := range servers {
		if s.ID == id {
			return s, true
		}
	}
	return SpeedTestServer{}, false
}

// findByTarget returns the server whose picker value matches, so a server
// picked by URL keeps the endpoint paths of that server.
func (c *speedTestServerCache) findByTarget(servers []SpeedTestServer, target string) (SpeedTestServer, bool) {
	for _, s := range servers {
		if s.Target() == target {
			return s, true
		}
	}
	return SpeedTestServer{}, false
}

// fetchSpeedTestServers downloads and parses a provider's server list.
func fetchSpeedTestServers(ctx context.Context, client *http.Client, provider string) ([]SpeedTestServer, error) {
	var url string
	switch provider {
	case SpeedTestProviderOokla:
		url = ooklaServerListURL
	case SpeedTestProviderLibreSpeed:
		url = libreSpeedServerListURL
	default:
		return nil, nil // Cloudflare picks its own PoC
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server list request failed: %s", resp.Status)
	}

	switch provider {
	case SpeedTestProviderOokla:
		var rows []ooklaServerRow
		if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
			return nil, fmt.Errorf("parsing ookla server list: %w", err)
		}
		out := make([]SpeedTestServer, 0, len(rows))
		for _, row := range rows {
			out = append(out, SpeedTestServer{
				ID:       row.ID,
				Name:     row.Name,
				Sponsor:  row.Sponsor,
				Country:  row.Country,
				Host:     row.Host,
				Distance: row.Distance,
			})
		}
		return out, nil

	default:
		var rows []libreSpeedServerRow
		if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
			return nil, fmt.Errorf("parsing librespeed server list: %w", err)
		}
		out := make([]SpeedTestServer, 0, len(rows))
		for _, row := range rows {
			out = append(out, SpeedTestServer{
				ID:           strconv.Itoa(row.ID),
				Name:         row.Name,
				Sponsor:      row.Sponsor,
				Country:      row.Country,
				URL:          strings.TrimRight(row.Server, "/"),
				DownloadPath: row.Download,
				UploadPath:   row.Upload,
				PingPath:     row.Ping,
			})
		}
		return out, nil
	}
}
