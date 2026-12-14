# Gate425

A macOS menu-bar app and command-line tool that keeps master credentials out of the reach of AI agents. The agent gets a short-lived derived token under a time-boxed grant that a human approved with biometry. The master key is never returned to any caller.

**[Download Gate425 0.6.0](https://raw.githubusercontent.com/heaven-8/acu-lux-files/89afa4dabe1d73abc115fc2e099d8354ec5d7e93/gate425/Gate425-0.6.0-566.dmg)** for macOS. The disk image is signed with Developer ID and notarized by Apple. [SHA-256 checksum](https://raw.githubusercontent.com/heaven-8/acu-lux-files/89afa4dabe1d73abc115fc2e099d8354ec5d7e93/gate425/Gate425-0.6.0-566.dmg.sha256). Open the image and drag Gate425 to Applications.

## Why

With heavy, everyday use of AI agents, the Confused Deputy Problem shows up: your agent is authorized to do everything you can do, so anything you can read, it can read.

The old answer was to keep secrets in a directory with `0600` permissions, or in a password manager. Against an agent running as your own user, that no longer holds.

Gate425 moves the storage into the macOS Keychain, gated by biometry, and adds an action log and a bounded lifetime for every grant. Biometry is what closes the key gap: it proves that the access was granted by a human, not by an AI agent.

## Status

**Alpha.** It works end to end on a Mac with Touch ID: import a credential, approve a request, get a derived token through MCP or the CLI. Interfaces and the on-disk format may still change. Not yet done:

- the grant log is local and an agent running as the same user could in principle tamper with it; a write-once log is planned;
- importing a kubeconfig that is already a single ServiceAccount (today only a cluster-admin kubeconfig is supported).

## Features

**GitHub Apps and token derivation.** Import a GitHub App private key once. It is stored in the Keychain, biometry-gated and bound to this device. An agent asks for an installation token for named repositories and permissions (presets: `read_repo`, `open_pr`, `manage_issues`) and receives one that expires, about an hour for GitHub itself and never past the grant. A normal-tier request is approved once per grant; a wider request (owner-wide repositories, admin) needs a separate approval. Extending a live grant is logged. A token can be written to a file so it never enters the chat context.

**Terraform: credentials for state and variables.** The state backend credentials (AWS or R2 profile, delivered through `credential_process` or as `export` lines) and the variables a plan needs (named secrets delivered as `export` lines) are fetched on demand and are not left in `~/.aws`, a `.env` file or the shell history. Gate425 does not encrypt the state itself; it controls who can reach the credentials that open it.

**Kubernetes derivation.** Import a cluster-admin kubeconfig. The agent never receives it: Gate425 asks the cluster for a short-lived ServiceAccount token scoped to one namespace and one ServiceAccount and hands out only that.

Also:

- **Infisical**: access tokens for an imported machine identity.
- **Paired Mac relay** for approval on a second Mac with signed verdicts.
- **Policy** written in CUE: TTL bounds and permission tiers an agent cannot widen.
- **Audit**: every request is recorded with the client, process chain and stated reason.
- **EVM test wallet**: address and transaction signing for test networks.

## Terraform / Terragrunt

The repository holds no secrets and does not call Gate425: state backend credentials (`credential_process` in `~/.aws/config`) and provider tokens (`kv-env`, `infisical-token` in `secret.env`) are fetched on demand under Touch ID and live only in the shell that runs the plan. Setup, step by step: [instructions/terraform.md](instructions/terraform.md).

## Agent interface

MCP is primary: `gate425 mcp`. Tools: `catalog`, `github_token`, `infisical_token`, `kubernetes_token`, `kv_env`, `aws_credential`, `repositories`, `status`, `wallet_address`, `wallet_send`. The CLI also ships `--version`, `infisical-secrets`, `infisical-token`, `kv-env`, `aws-credential` and `aws-env`.

## Build

Requirements are macOS 27, Xcode, [XcodeGen](https://github.com/yonaskolb/XcodeGen), and Go for the Kubernetes transport helper.

```sh
xcodegen generate
xcodebuild -project Gate425.xcodeproj -scheme Gate425 -configuration Debug \
  -destination 'platform=macOS' build \
  CODE_SIGNING_ALLOWED=NO APP_BUNDLE_ID=app.gate425.unsigned
xcodebuild -project Gate425.xcodeproj -scheme Gate425 -configuration Debug \
  -destination 'platform=macOS' -only-testing:Gate425Tests test \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO APP_BUNDLE_ID=app.gate425.unsigned
```

The build produces `Gate425.app` with the `Gate425Main` executable and the `gate425` CLI. To exercise the protected Keychain on a signed development build, configure your Apple developer team, application group, and Keychain access group.

## License

Source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE): free to use, modify and share for **noncommercial** purposes, including building it yourself for personal use. If you make money with it or sell it, a commercial license is needed: open an issue in this repository.

`SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0`

This is deliberately not an OSI open-source license, since an OSI license cannot restrict commercial use.
