# Terraform / Terragrunt with Gate425

Goal: the repository holds no secrets and does not know about Gate425. The state backend credentials and the provider tokens are fetched on demand, under Touch ID, and live only in the shell that runs the plan. A colleague without Gate425 runs the same repository with a plain `secret.env`.

All names below are placeholders. Replace them with your own.

## 1. Add the credentials to Gate425

Settings > Sources, then approve each import with Touch ID. The secret is stored in the Keychain; Gate425 keeps only the name, a generated uid and the key names.

- **AWS profile** (the S3-compatible state backend, for example R2): name `r2_example`, access key id, secret, optional session token.
- **KV source** (static named secrets for providers): Add Source > KV, name `example_cloudflare_dns`, one `KEY` / value pair per variable (`CF_DNS_TOKEN`); a second source `example_hetzner` with `HCLOUD_TOKEN`.

The key name is the environment variable name the Terraform provider reads.

## 2. Point the AWS profile at Gate425

In `~/.aws/config` keep only the profile name and the command:

```ini
[profile r2_example]
credential_process = /Applications/Gate425.app/Contents/MacOS/gate425 aws-credential --profile r2_example
```

Remove the static `[r2_example]` block from `~/.aws/credentials`; while it exists the AWS SDK uses it and never calls the command. The `root.hcl` of the repository stays unchanged and reads the profile name from the environment: `profile = get_env("R2_PROFILE")`.

## 3. `secret.example`

Copy it to `secret.env` next to the unit and edit. `secret.env` holds no values, only calls.

```sh
# R2 profile (state backend): a profile in ~/.aws/config.
# With Gate425 that profile reads its key through:
#   credential_process = /Applications/Gate425.app/Contents/MacOS/gate425 aws-credential --profile r2_example
export R2_PROFILE=r2_example

# Cloudflare API token: Zone Read + DNS Edit on the zone.
# Without Gate425, instead of the eval line below:
# export CF_DNS_TOKEN=""
eval "$(/Applications/Gate425.app/Contents/MacOS/gate425 kv-env --source example_cloudflare_dns CF_DNS_TOKEN)"

# Hetzner Cloud API token.
eval "$(/Applications/Gate425.app/Contents/MacOS/gate425 kv-env --source example_hetzner HCLOUD_TOKEN)"
```

Run:

```sh
source ./secret.env && terragrunt plan
```

The first call per profile or source asks for Touch ID; later calls reuse the live grant. Nothing is written to disk and the values die with the shell. If a key is missing the output is empty and the exit code is 7 (ambiguous source: 8, bad arguments: 64); add `|| return` after an `eval` line to stop `source` there.
