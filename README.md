# Gate425

A macOS menu-bar app and command-line tool that keeps master credentials out of the reach of AI agents. The agent gets a short-lived derived token under a time-boxed grant that a human approved with biometry. The master key is never returned to any caller.

The one way keys leave the Keychain is a backup you make yourself: Settings › Sources › *Export backup…* writes an encrypted file that opens only with the recovery key shown at export; *Restore from backup…* brings the sources back without overwriting anything.

**[Download Gate425 0.7.8](https://raw.githubusercontent.com/heaven-8/acu-lux-files/20c0904b4b3f80b1beb085c926efddaef6ef8f09/gate425/Gate425-0.7.8-741.dmg)** for macOS. The disk image is signed with Developer ID and notarized by Apple. [SHA-256 checksum](https://raw.githubusercontent.com/heaven-8/acu-lux-files/20c0904b4b3f80b1beb085c926efddaef6ef8f09/gate425/Gate425-0.7.8-741.dmg.sha256). Open the image and drag Gate425 to Applications.

## Why

With heavy, everyday use of AI agents, the Confused Deputy Problem shows up: your agent is authorized to do everything you can do, so anything you can read, it can read.

The old answer was to keep secrets in a directory with `0600` permissions, or in a password manager. Against an agent running as your own user, that no longer holds.

Gate425 moves the storage into the macOS Keychain, gated by biometry, and adds an action log and a bounded lifetime for every grant. Biometry is what closes the key gap: it proves that the access was granted by a human, not by an AI agent.

## Status

**Alpha.** It works end to end on a Mac with Touch ID: import a credential, approve a request, get a derived token through MCP or the CLI. Interfaces and the on-disk format may still change. Not yet done:

- the grant log is local and an agent running as the same user could in principle tamper with it; a write-once log is planned;
- importing a kubeconfig that is already a single ServiceAccount (today only a cluster-admin kubeconfig is supported).

## Features

**GitHub Apps and token derivation.** Import a GitHub App private key once. It is stored in the Keychain, biometry-gated and bound to this device (on a Mac without biometry you can opt in to approving it with your macOS password instead, which is weaker). An agent asks for an installation token for named repositories and permissions (`read_repo`, `open_pr`, `manage_issues`). GitHub issues hour-long tokens. Gate425 attempts to revoke all outstanding tokens when the grant ends. A normal-tier request is approved once per grant, whether or not it names repositories (without them the token covers every repository of the installation). A wider request (admin, permissions beyond the normal tier) needs a separate approval. Extending a live grant is logged. A token can be written to a file so it never enters the chat context.

**Terraform: credentials for state and variables.** The state backend credentials (AWS or R2 profile, delivered through `credential_process` or as `export` lines) and the variables a plan needs (named secrets delivered as `export` lines) are fetched on demand and are not left in `~/.aws`, a `.env` file or the shell history. Gate425 does not encrypt the state itself; it controls who can reach the credentials that open it.

**A Mac without biometry.** With *Allow password approval* on (off by default), every source type (GitHub App, Infisical, Kubernetes, AWS/R2, KV) can be added there and approved with the macOS account password. This is weaker than Touch ID: whoever knows the password can approve. A password never opens a secret stored behind Touch ID, and backups leave these sources out.

**Kubernetes derivation.** Import a cluster-admin kubeconfig. The agent never receives it: Gate425 asks the cluster for a short-lived ServiceAccount token scoped to one namespace and one ServiceAccount and hands out only that.

Also:

- **Infisical** supports access tokens or restricted reads of individual secret keys for an imported machine identity.
- **Relay** from a second Mac: the agent calls on one Mac, the approval and the keys stay on the other. In mixed mode the second Mac can also hold records of its own (GitHub Apps, Kubernetes clusters, Infisical identities, AWS/R2 profiles, KV sources): a request that names one is approved and served there, for when the other Mac is out of reach.
- **Policy** written in CUE: TTL bounds and permission tiers an agent cannot widen.
- **Audit**: every request is recorded with the client, process chain and stated reason.

**Source groups.** In Settings → Sources, you can label imported KV, AWS/R2, Infisical, and Kubernetes sources into groups. When a request is approved with groups enabled, Gate425 includes the union of every eligible label directly assigned to the requested source; it does not follow labels transitively, and overlapping sources are granted once. The additional members are shown on the approval sheet. The configured source limit (10 by default, up to 100) applies to the whole approval including its requested source; if the union exceeds it, only the requested source is approved. Per-label assignment limits still apply. Group grants are separate per source and keep each source's configured lifetime; changing a label, membership, risk level, or source while approval is open cancels the group grant. Grant creation is recorded in the unified audit log separately from later provider requests. Each label has one risk level, and a source may have multiple labels of that same level. GitHub App approvals remain independent because they are scoped to an owner. The same rules apply to local and relayed requests. Manage labels on the Mac that grants access.

## Terraform / Terragrunt

The repository holds no secrets and does not call Gate425: state backend credentials (`credential_process` in `~/.aws/config`) and provider tokens (`kv-env`, `infisical-token` in `secret.env`) are fetched on demand under Touch ID and live only in the shell that runs the plan. Setup, step by step: [instructions/terraform.md](instructions/terraform.md).

## Agent interface

MCP is primary: `gate425 mcp`. Tools: `catalog`, `github_token`, `infisical_token`, `kubernetes_token`, `kv_env`, `aws_credential`, `repositories`, `status`. The CLI also ships `--version`, `infisical-secrets`, `infisical-token`, `kv-env`, `aws-credential` and `aws-env`. GitHub login lifetimes use seconds in the MCP `ttl_seconds` argument and the CLI `--ttl-seconds` flag; the catalog reports login and elevation bounds in seconds.

### GitHub token lifetime

By default, `github_token` reuses a matching token only when it has **more than 45 minutes** left. Otherwise Gate425 requests a new one without another prompt under a covering live grant. Both inline and file replies include `cached` (true for reuse) and `expires_at` (GitHub's expiry).

For a job on another machine, pass `"min_remaining_minutes": 55` to require at least 55 minutes until token expiry. An integer from 1 to 59 replaces the default threshold. Check `grant_expires_at` too. A grant can end earlier, and this option leaves its lifetime unchanged.

### Restricted Infisical reads

In Settings › Sources, add or replace an Infisical identity and enter a JSON array in **Allowed secrets**.

```json
[
  {
    "project_id": "00000000-0000-4000-8000-000000000001",
    "environment": "prod",
    "secret_path": "/app",
    "secret_name": "DATABASE_URL"
  }
]
```

Gate425 checks every requested entry against the list and keeps the Infisical access token inside the app. Each entry matches one exact project, environment, folder, and key. Use `[]` to deny all reads. Leaving the field blank on replacement keeps the current settings. A new identity with a blank field uses its full Infisical permissions.

Run `gate425 infisical-secrets --identity <provider-id> --request <file-or->`. The request is a JSON array with the same four fields plus `name`, the key used in the response's `secrets` map. Use `--request -` to read JSON from standard input.

## Build

Requirements are macOS 27.3 or later, Xcode, [XcodeGen](https://github.com/yonaskolb/XcodeGen), and Go for the Kubernetes transport helper.

```sh
xcodegen generate
xcodebuild -project Gate425.xcodeproj -scheme Gate425 -configuration Debug \
  -destination 'platform=macOS' build \
  CODE_SIGNING_ALLOWED=NO APP_BUNDLE_ID=app.gate425.unsigned
xcodebuild -project Gate425.xcodeproj -scheme Gate425 -configuration Debug \
  -destination 'platform=macOS' -only-testing:Gate425Tests test \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO APP_BUNDLE_ID=app.gate425.unsigned
```

The feature catalog ([feature.md](feature.md), in Russian) is rendered and checked with [Bun](https://bun.sh) and [CUE](https://cuelang.org): `bun scripts/render-features.ts` and `bun scripts/features-check.ts`.

The build produces `Gate425.app` with the `Gate425Main` executable and the `gate425` CLI. To exercise the protected Keychain on a signed development build, configure your Apple developer team, application group, and Keychain access group.

## License

Source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE): free to use, modify and share for **noncommercial** purposes, including building it yourself for personal use. If you make money with it or sell it, a commercial license is needed: open an issue in this repository.

`SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0`

This is deliberately not an OSI open-source license, since an OSI license cannot restrict commercial use.
