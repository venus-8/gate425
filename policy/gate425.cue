// Bundled normal tier and TTL bounds.
// Owners reachable are where the GitHub App is installed; no per-client rules.
package policy

#Policy & {
	version: 2
	grant: {
		default_ttl_hours:   4
		max_ttl_hours:       24
		elevation_ttl_hours: 1
		max_r2_ttl_minutes:  720
	}
	normal: {
		contents:      "write"
		pull_requests: "write"
		issues:        "write"
		metadata:      "read"
		actions:       "read"
	}
}
