// Schema for the bundled grant policy. Compiled to policy.json (make policy).
// close() is not recursive: every nested map is closed on its own.
// #noFoldClash: two keys that differ only by case are invalid (case-insensitive volume).
// v2: no owners, repos or clients — only the normal-tier ceiling and TTL bounds.
package policy

import (
	"list"
	"strings"
)

#PermissionLevel: "read" | "write" | "admin"

// GitHub App permission name (contents, pull_requests, …).
#PermissionKey: =~"^[a-z][a-z0-9_]*$"

// Two keys equal after strings.ToLower are invalid.
#noFoldClash: {
	m: [string]: _
	_unique: true & list.UniqueItems([for k, _ in m {strings.ToLower(k)}])
}

#Policy: close({
	version: 2
	grant: close({
		default_ttl_hours:    int & >0
		max_ttl_hours:        int & >0
		elevation_ttl_hours:  int & >0
		// R2 aws-credential window ceiling in minutes.
		max_r2_ttl_minutes:   int & >0
		// Ceiling is never below the default.
		_ttlOrder: true & (max_ttl_hours >= default_ttl_hours)
	})
	normal: close({
		[#PermissionKey]: #PermissionLevel
	})
	_normalFold: #noFoldClash & {m: normal}
})
