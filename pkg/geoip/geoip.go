// Package geoip provides IP geolocation lookup functionality using ip-api.com.
package geoip

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

const (
	// DefaultBatchEndpoint is the ip-api.com batch lookup endpoint.
	DefaultBatchEndpoint = "http://ip-api.com/batch"

	// DefaultBatchSize is the maximum number of IPs per batch request.
	DefaultBatchSize = 100

	// DefaultRateLimitDelay is the delay between batch requests (15 req/min limit).
	DefaultRateLimitDelay = 5 * time.Second

	// DefaultTimeout is the HTTP client timeout.
	DefaultTimeout = 30 * time.Second
)

// DefaultFields are the fields requested from ip-api.com.
var DefaultFields = []string{
	"status", "message", "query", "country", "countryCode",
	"region", "regionName", "city", "zip", "lat", "lon",
	"timezone", "isp", "org", "as", "asname",
}

// GeoIPResult represents geolocation data for a single IP.
type GeoIPResult struct {
	Status      string  `json:"status"`
	Message     string  `json:"message,omitempty"`
	Query       string  `json:"query"`
	Country     string  `json:"country"`
	CountryCode string  `json:"countryCode"`
	Region      string  `json:"region"`
	RegionName  string  `json:"regionName"`
	City        string  `json:"city"`
	Zip         string  `json:"zip"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
	Timezone    string  `json:"timezone"`
	ISP         string  `json:"isp"`
	Org         string  `json:"org"`
	AS          string  `json:"as"`
	ASName      string  `json:"asname"`
}

// IsSuccess returns true if the lookup was successful.
func (r *GeoIPResult) IsSuccess() bool {
	return r.Status == "success"
}

// ClientConfig holds configuration for the GeoIP client.
type ClientConfig struct {
	Enabled        bool
	BatchSize      int
	RateLimitDelay time.Duration
	Timeout        time.Duration
	Fields         []string
}

// Client performs IP geolocation lookups.
type Client struct {
	config     ClientConfig
	httpClient *http.Client
	endpoint   string
}

// NewClient creates a new GeoIP client with the given configuration.
func NewClient(cfg ClientConfig) *Client {
	// Apply defaults
	if cfg.BatchSize <= 0 || cfg.BatchSize > DefaultBatchSize {
		cfg.BatchSize = DefaultBatchSize
	}
	if cfg.RateLimitDelay <= 0 {
		cfg.RateLimitDelay = DefaultRateLimitDelay
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if len(cfg.Fields) == 0 {
		cfg.Fields = DefaultFields
	}

	return &Client{
		config: cfg,
		httpClient: &http.Client{
			Timeout: cfg.Timeout,
		},
		endpoint: DefaultBatchEndpoint,
	}
}

// IsEnabled returns whether geolocation lookups are enabled.
func (c *Client) IsEnabled() bool {
	return c.config.Enabled
}

// LookupIPs performs batch geolocation lookups for the given IP addresses.
// Returns a map of IP address to GeoIPResult.
func (c *Client) LookupIPs(ips []string) (map[string]*GeoIPResult, error) {
	if !c.config.Enabled {
		return make(map[string]*GeoIPResult), nil
	}

	if len(ips) == 0 {
		return make(map[string]*GeoIPResult), nil
	}

	// Deduplicate IPs
	uniqueIPs := deduplicateIPs(ips)

	results := make(map[string]*GeoIPResult)

	// Process in batches
	for i := 0; i < len(uniqueIPs); i += c.config.BatchSize {
		end := i + c.config.BatchSize
		if end > len(uniqueIPs) {
			end = len(uniqueIPs)
		}

		batch := uniqueIPs[i:end]
		batchResults, err := c.batchLookup(batch)
		if err != nil {
			return results, fmt.Errorf("batch lookup failed for batch starting at %d: %w", i, err)
		}

		for ip, result := range batchResults {
			results[ip] = result
		}

		// Rate limit between batches (except for last batch)
		if end < len(uniqueIPs) {
			time.Sleep(c.config.RateLimitDelay)
		}
	}

	return results, nil
}

// batchLookup performs a single batch lookup request.
func (c *Client) batchLookup(ips []string) (map[string]*GeoIPResult, error) {
	// Build request payload
	type queryItem struct {
		Query  string `json:"query"`
		Fields string `json:"fields"`
	}

	fieldsStr := buildFieldsString(c.config.Fields)
	payload := make([]queryItem, len(ips))
	for i, ip := range ips {
		payload[i] = queryItem{
			Query:  ip,
			Fields: fieldsStr,
		}
	}

	jsonPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request payload: %w", err)
	}

	resp, err := c.httpClient.Post(c.endpoint, "application/json", bytes.NewReader(jsonPayload))
	if err != nil {
		return nil, fmt.Errorf("HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	var results []GeoIPResult
	if err := json.NewDecoder(resp.Body).Decode(&results); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	// Map results by query IP
	resultMap := make(map[string]*GeoIPResult)
	for i := range results {
		result := &results[i]
		resultMap[result.Query] = result
	}

	return resultMap, nil
}

// deduplicateIPs removes duplicate IP addresses from the slice.
func deduplicateIPs(ips []string) []string {
	seen := make(map[string]struct{})
	result := make([]string, 0, len(ips))

	for _, ip := range ips {
		if ip == "" || ip == "*" {
			continue
		}
		if _, exists := seen[ip]; !exists {
			seen[ip] = struct{}{}
			result = append(result, ip)
		}
	}

	return result
}

// buildFieldsString builds a comma-separated string of field names.
func buildFieldsString(fields []string) string {
	if len(fields) == 0 {
		return ""
	}

	var buf bytes.Buffer
	for i, field := range fields {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.WriteString(field)
	}
	return buf.String()
}
