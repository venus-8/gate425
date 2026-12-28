# Gate425: security first

Gate425 is not a key vault. It is a gate to the macOS Keychain. Your master credentials stay in the Keychain; Gate425 reads one only at the moment it derives a short-lived token from it, and an AI agent never gets the master.

## Keys stay in the Keychain, where nobody else can see them

- **Data Protection Keychain** (`kSecUseDataProtectionKeychain`), the modern keychain macOS shares with iOS. Its items are not shown in Keychain Access, and the `security` CLI does not find them (`security find-generic-password -s app.gate425.vault` → "could not be found").
- **Bound to the developer's Team ID.** Items sit in the access group `<TeamID>.app.gate425`: only a binary signed by that team and carrying that entitlement can read them. An agent running as your macOS user, with your files and your shell, cannot.
- **This Mac only** (`WhenUnlockedThisDeviceOnly`, not synchronizable): never synced to iCloud, never restored onto another Mac from a backup, unreadable while the Mac is locked.
- **One way out, and it is yours.** Settings › Sources › *Export backup…* asks for Touch ID and writes every source key into one file encrypted with AES-256-GCM under a random recovery key shown once. Whoever holds both the file and that recovery key has every key, so keep them apart. The app has no CLI command or MCP tool for export or restore.
- **Touch ID on every read of a GitHub App key** (`biometryCurrentSet`). Enrolling a new fingerprint invalidates the item, so a fingerprint added later cannot open it.
- **One opt-in exception, for a Mac without biometry.** With Settings › Sources › *Allow password approval* on (off by default), a source added there (GitHub App, Infisical, Kubernetes, AWS/R2, KV) is protected by your macOS account password instead (`userPresence`). This is weaker than Touch ID: whoever knows the password can approve. A password never opens a secret stored behind Touch ID, and backups leave these sources out.

## Agents get tokens, never keys

- The master key is never returned to any caller. An agent gets only what is derived from it: a GitHub App installation token (about one hour), an Infisical token, a Kubernetes ServiceAccount credential.
- **Time-boxed grant.** The first request opens a grant you approve with Touch ID; it ends on its own. Tokens are minted again under the grant, and a new grant asks again.
- **Least privilege by default.** A normal grant has a fixed permission ceiling. Owner-wide access, admin, or anything above the ceiling needs a separate, shorter elevation approval.
- **Every request states its reason**, shown to you in the approval, and every call is logged to the unified log (subsystem `app.gate425`).
- **File delivery.** A token can be handed over as a file, so the raw token never enters the agent's model context.

## Sandboxed, and the CLI cannot reach the internet

- The app and the `gate425` CLI (the MCP server agents talk to) both run in the App Sandbox.
- The CLI has no network entitlement. Only the app talks to GitHub, Infisical or a cluster.
- CLI and app talk over a Unix socket inside the App Group container: directory mode 0700, socket created under umask 0177.
- The CLI checks the app's code signature (Team ID requirement) before it trusts the other end of the socket.

## No servers

- No account, no backend, no analytics, no telemetry, no crash reporting. Nothing goes to the developer.
- The network carries only what you configured: `api.github.com`, your Infisical host, and your clusters.
- Paired Macs talk directly over the local network with TLS. No cloud relay.

## Modern cryptography

- No RSA wherever Gate425 picks the algorithm: X25519, P-256, Ed25519; AES-GCM or ChaCha20-Poly1305; HKDF-SHA256.
- RSA appears in one place only: the GitHub App JWT, because GitHub accepts RS256 only.
