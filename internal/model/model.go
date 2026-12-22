package model

import (
	"time"
)

// Domain represents one scan target with its resolved IPs and CMS detections.
type Domain struct {
	Host       string      `json:"host"`
	IPs        []string    `json:"ips,omitempty"`
	ResolvedAt time.Time   `json:"resolved_at,omitempty"`
	CMS        []CMSResult `json:"cms,omitempty"`
	IsIP       bool        `json:"is_ip"`
}

// CMSResult is one CMS detection with confidence and evidence.
type CMSResult struct {
	Name       string    `json:"name"`
	Version    string    `json:"version,omitempty"`
	Vendor     string    `json:"vendor,omitempty"`
	Category   string    `json:"category,omitempty"`
	URLs       []string  `json:"urls,omitempty"`
	Signals    []string  `json:"signals"`
	Confidence float64   `json:"confidence"`
	Status     string    `json:"status"` // confirmed | probable | potential | unknown
	Timestamp  time.Time `json:"timestamp"`
	Conflict   bool      `json:"conflict,omitempty"`
}

// IPResult records a discovered IP address for a domain.
type IPResult struct {
	Host   string `json:"host"`
	IP     string `json:"ip"`
	Family string `json:"family"` // ipv4 | ipv6
}

// ScanStats holds final scan statistics.
type ScanStats struct {
	TotalInputTargets     int            `json:"total_input_targets"`
	TotalValidDomains     int            `json:"total_valid_domains"`
	TotalDirectIPTargets  int            `json:"total_direct_ip_targets"`
	TotalResolvedIPv4     int            `json:"total_resolved_ipv4"`
	TotalResolvedIPv6     int            `json:"total_resolved_ipv6"`
	TotalUniqueIPs        int            `json:"total_unique_ips"`
	TotalEndpointsScanned int            `json:"total_endpoints_scanned"`
	TotalCMSDetections    int            `json:"total_cms_detections"`
	TotalUniqueDomains    int            `json:"total_unique_domains_detected"`
	PerCMSDomainCounts    map[string]int `json:"per_cms_domain_counts"`
	UnknownTargetCount    int            `json:"unknown_target_count"`
	FailedRequestCount    int            `json:"failed_request_count"`
	TotalScanDuration     string         `json:"total_scan_duration"`
}
