// Bundled normal tier and TTL bounds.
// Owners reachable are where the GitHub App is installed; no per-client rules.
package policy

#Policy & {
	version: 2
	grant: {
		default_ttl_seconds:   14400
		max_ttl_seconds:       86400
		elevation_ttl_seconds: 3600
		max_r2_ttl_seconds:    43200
	}
	normal: {
		contents:      "write"
		pull_requests: "write"
		issues:        "write"
		metadata:      "read"
		actions:       "read"
	}
}
