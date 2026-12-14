import Foundation

/// Pure string helpers for the owner-facing UI. No SwiftUI; unit-tested.
/// Counts go through `String(n)`: extractor types bare `Int` as `%@`,
/// the compiler as `%lld`; one catalog key can carry only one form.
enum UIFormatting {
    /// Time left until `deadline`, updating each second: "2h 15m", "45m 12s", "12s", or "expired".
    static func remainingTimeText(until deadline: Date, now: Date) -> String {
        let seconds = Int(deadline.timeIntervalSince(now).rounded(.down))
        guard seconds > 0 else { return String(localized: "expired") }
        let hours = seconds / 3600
        let minutes = (seconds % 3600) / 60
        let secs = seconds % 60
        if hours > 0 {
            return minutes > 0
                ? String(localized: "\(String(hours))h \(String(minutes))m")
                : String(localized: "\(String(hours))h")
        }
        if minutes > 0 {
            return secs > 0
                ? String(localized: "\(String(minutes))m \(String(secs))s")
                : String(localized: "\(String(minutes))m")
        }
        return String(localized: "\(String(secs))s")
    }

    /// Owner-facing sentence for a vault / import failure. Never includes key bytes.
    static func vaultErrorSentence(_ error: Error) -> String {
        switch error {
        case GitHubKeyImportError.phoneNotReachable:
            return String(localized: "Your iPhone is not connected: open PassSumo on it and try again.")
        case GitHubKeyImportError.phoneTimedOut:
            return String(localized: "Your iPhone did not answer in time.")
        case PhoneApprovalHost.EnrollError.noCapablePhone:
            return String(localized: "No paired iPhone can hold the key: pair your iPhone again.")
        case PhoneApprovalHost.EnrollError.limitReached:
            return String(localized: "Your iPhone holds too many sealed secrets for this Mac.")
        case PhoneApprovalHost.EnrollError.failed:
            return String(localized: "The key could not be sealed for your iPhone.")
        case GitHubAppListError.unknownApp:
            return String(localized: "That App is not in the list.")
        case GitHubAppListError.duplicateAppID:
            return String(localized: "This App ID is already in the list: use Replace key on it.")
        case GitHubAppListError.ambiguousSelector:
            return String(localized: "App ID or alias already in use. Choose a unique alias or rename the conflicting App.")
        case GitHubAppListError.phoneSealedAppExists:
            return String(localized: "Only one App can be approved through the iPhone for now.")
        default:
            break
        }
        guard let vaultError = error as? VaultError else {
            return String(localized: "Import failed.")
        }
        switch vaultError {
        case .noBiometry:
            return String(localized: "This Mac has no Touch ID: pair your iPhone first")
        case .cancelled:
            return String(localized: "Import cancelled.")
        case .invalidConfig:
            return String(localized: "App ID is digits only; the alias is at most 100 characters, no control characters.")
        case .invalidKey(.notPEM):
            return String(localized: "That file is not a PEM private key.")
        case .invalidKey(.encrypted):
            return String(localized: "Encrypted PEM keys are not supported: export an unencrypted key.")
        case .invalidKey(.unsupportedType):
            return String(localized: "Only RSA private keys are supported.")
        case .invalidKey(.malformedDER):
            return String(localized: "The key file is malformed.")
        case .invalidKey(.keyTooSmall(let bits)):
            return String(localized: "RSA key is too small (\(String(bits)) bits).")
        case .invalidKey(.rejectedBySecurity):
            return String(localized: "macOS rejected this key.")
        case .authorizationRequired:
            return String(localized: "Touch ID authorization failed.")
        case .missingEntitlement:
            return String(localized: "This build cannot use the keychain (missing entitlement).")
        case .notConfigured:
            return String(localized: "No key imported.")
        case .keychain:
            return String(localized: "Keychain could not store or read the key.")
        case .signingFailed:
            return String(localized: "The key could not sign.")
        case .keyNotLoaded:
            return String(localized: "The key is not loaded.")
        case .unlockMismatch:
            return String(localized: "This approval cannot open the key as it is stored on this Mac: import the key again.")
        }
    }

    /// Settings list line for a key: size, SHA-256 fingerprint, import date. Missing → "unknown".
    /// Each `·`-separated segment uses U+00A0 inside so the line only wraps at a separator.
    static func keyMetadataLine(bits: Int?, fingerprint: String?, importedAt: Date?) -> String {
        let bitsText = bits.map { String(localized: "\(String($0))-bit") } ?? String(localized: "unknown")
        let fingerprintText = fingerprint ?? String(localized: "unknown")
        let importedText: String
        if let importedAt {
            importedText = importedAt.formatted(date: .abbreviated, time: .omitted)
        } else {
            importedText = String(localized: "unknown")
        }
        return [
            asUnbreakableSegment(String(localized: "key: \(bitsText)")),
            asUnbreakableSegment(String(localized: "SHA256:\(fingerprintText)")),
            asUnbreakableSegment(String(localized: "imported \(importedText)")),
        ].joined(separator: " · ")
    }

    /// Grants window status: "N GitHub Apps", the single App's display name, or none imported.
    static func githubAppsStatusLine(apps: [GitHubAppRecord]) -> String {
        switch apps.count {
        case 0: return String(localized: "No key imported")
        case 1: return apps[0].displayName
        default: return String(localized: "\(String(apps.count)) GitHub Apps")
        }
    }

    /// Pending-authorization countdown: whole seconds left ("162 s") or "expired".
    static func countdownSecondsText(until deadline: Date, now: Date) -> String {
        let seconds = Int(deadline.timeIntervalSince(now).rounded(.down))
        guard seconds > 0 else { return String(localized: "expired") }
        return String(localized: "\(String(seconds)) s")
    }

    /// Grant row clock: "Expires HH:mm" in the given calendar (24-hour, zero-padded).
    static func expiresClockText(at date: Date, calendar: Calendar = .current) -> String {
        let hour = calendar.component(.hour, from: date)
        let minute = calendar.component(.minute, from: date)
        let hh = String(format: "%02d", hour)
        let mm = String(format: "%02d", minute)
        return String(localized: "Expires \(hh):\(mm)")
    }

    /// Pending card TTL pill: "TTL 4 h".
    static func ttlHoursPillText(_ hours: Int) -> String {
        String(localized: "TTL \(String(hours)) h")
    }

    /// Login sheet: title of the calmer "what approving does" block (GitHub).
    static func loginApprovingTitle(ttlHours: Int, owner: String) -> String {
        String(localized: "Approving opens a \(String(ttlHours)) h login for \(owner)")
    }

    /// Login sheet: Infisical approving-block title.
    static func loginApprovingTitleInfisical(ttlHours: Int) -> String {
        String(localized: "Approving opens a \(String(ttlHours)) h login for this identity")
    }

    /// Login sheet: Infisical "Asks for" chip text.
    static func loginAsksForInfisicalToken() -> String {
        String(localized: "an access token of this machine identity")
    }

    /// Login sheet: Infisical Covers row (grant detail keeps the shorter scope line).
    static func loginInfisicalCoversLine() -> String {
        String(localized: "Full access of this machine identity (set in Infisical)")
    }

    /// Login sheet: Kubernetes approving-block title.
    static func loginApprovingTitleKubernetes(ttlHours: Int) -> String {
        String(localized: "Approving opens a \(String(ttlHours)) h login for this cluster")
    }

    /// Login sheet: Kubernetes "Asks for" chip text.
    static func loginAsksForKubernetesToken() -> String {
        String(localized: "a short-lived ServiceAccount token")
    }

    /// Login sheet: Kubernetes Covers row — this SA's RBAC.
    static func loginKubernetesCoversLine(namespace: String, serviceAccount: String) -> String {
        String(localized: "RBAC of ServiceAccount \(serviceAccount) in \(namespace)")
    }

    /// Login sheet: AWS approving-block title.
    static func loginApprovingTitleR2(ttlMinutes: Int) -> String {
        String(localized: "Approving opens a \(String(ttlMinutes)) min login for this profile")
    }

    /// Login sheet: AWS "Asks for" chip text.
    static func loginAsksForR2Credential() -> String {
        String(localized: "a temporary AWS credential")
    }

    static func loginApprovingTitleWallet(ttlHours: Int) -> String {
        String(localized: "Approving opens a \(String(ttlHours)) h login for this wallet")
    }

    static func loginAsksForWallet() -> String {
        String(localized: "test-wallet send and address")
    }

    /// KV login sheet: what the grant covers once approved.
    static func loginApprovingTitleKV(ttlHours: Int) -> String {
        String(localized: "Approving opens a \(String(ttlHours)) h login for this KV source")
    }

    /// KV sheet "Keys" row: the requested env var names, comma separated. Names are data.
    static func kvRequestedKeysLine(_ keys: [String]) -> String {
        keys.joined(separator: ", ")
    }

    /// Grant row / detail: KV login window line.
    static func kvGrantScopeLine(ttlHours: Int) -> String {
        String(localized: "Environment secrets of this KV source, \(String(ttlHours)) h login")
    }

    /// Grant row / detail: R2 login window line.
    static func r2GrantScopeLine(ttlMinutes: Int?) -> String {
        let minutes = ttlMinutes ?? R2CredentialMinutes.defaultMinutes
        return String(localized: "\(String(minutes)) min")
    }

    static func walletGrantScopeLine(ttlHours: Int) -> String {
        String(localized: "\(String(ttlHours)) h")
    }

    /// Touch ID row description (screen 7): same copy in paused and listening.
    static func approvalTouchIDDescription(
        ttlHours: Int,
        ttlMinutes: Int? = nil,
        owner: String
    ) -> String {
        if let ttlMinutes {
            return String(localized: "Unseals key and opens \(String(ttlMinutes)) min login for \(owner).")
        }
        return String(localized: "Unseals key and opens \(String(ttlHours)) h login for \(owner).")
    }

    /// Login request block: "Requested by <agent> (<client>)" (/ Stitch 7).
    static func loginRequestedByLine(product: String, clientName: String) -> String {
        String(localized: "Requested by \(product) (\(clientName))")
    }

    /// GitHub TARGET REPOSITORY headline + optional subtitle for owner-wide.
    static func loginTargetRepositoryHeadline(
        owner: String,
        repositories: [String]
    ) -> (title: String, subtitle: String?) {
        if repositories == ["*"] || repositories.isEmpty {
            return (owner, String(localized: "All repositories"))
        }
        if repositories.count == 1 {
            return ("\(owner) / \(repositories[0])", nil)
        }
        return ("\(owner) / \(repositories.joined(separator: ", "))", nil)
    }

    /// Approval panel header (screen 7 redraw): "Expires prompt in N s" from remaining seconds.
    static func approvalExpiresPromptLabel(secondsRemaining: Int) -> String {
        String(localized: "Expires prompt in \(String(max(secondsRemaining, 0))) s")
    }

    /// Legacy fixed-duration label kept for callers that only have started/deadline once.
    static func approvalTimeoutLabel(startedAt: Date, deadline: Date) -> String {
        let seconds = Int(deadline.timeIntervalSince(startedAt).rounded())
        return approvalExpiresPromptLabel(secondsRemaining: max(seconds, 0))
    }

    /// Approval panel footer (screen 7): static copy; countdown lives in the header pill.
    static func approvalAutoDenyText(secondsRemaining: Int) -> String {
        _ = secondsRemaining
        return String(localized: "Auto-denies on timeout · Esc to deny")
    }

    /// Screen 7b header countdown: "168 s left".
    static func broadGrantSecondsLeftLabel(secondsRemaining: Int) -> String {
        String(localized: "\(String(max(secondsRemaining, 0))) s left")
    }

    /// Screen 7b footer left: "Expires prompt in 168 s · Auto-denies on timeout".
    static func broadGrantFooterCountdown(secondsRemaining: Int) -> String {
        String(
            localized: "Expires prompt in \(String(max(secondsRemaining, 0))) s · Auto-denies on timeout"
        )
    }

    /// Screen 7b footer right: "180 s limit".
    static func broadGrantLimitLabel(seconds: Int) -> String {
        String(localized: "\(String(max(seconds, 0))) s limit")
    }

    /// Grant would expire at this clock if approved now: "Until HH:mm".
    static func untilClockText(at date: Date, calendar: Calendar = .current) -> String {
        let hour = calendar.component(.hour, from: date)
        let minute = calendar.component(.minute, from: date)
        let hh = String(format: "%02d", hour)
        let mm = String(format: "%02d", minute)
        return String(localized: "Until \(hh):\(mm)")
    }

    /// Compact grant id for detail: `gr_` + first 8 hex of the UUID (no dashes).
    /// Grant id data — left untranslated on purpose.
    static func grantIDShortText(_ id: UUID) -> String {
        let hex = id.uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        return "gr_\(hex.prefix(8))"
    }

    /// Detail status line: "Grant ID gr_… · Active (2h 15m left)" or "… · expired".
    static func grantDetailStatusLine(id: UUID, expiresAt: Date, now: Date) -> String {
        let remaining = remainingTimeText(until: expiresAt, now: now)
        let shortID = grantIDShortText(id)
        if remaining == String(localized: "expired") {
            return String(localized: "Grant ID \(shortID) · expired")
        }
        return String(localized: "Grant ID \(shortID) · Active (\(remaining) left)")
    }

    /// "Approved Via" line: "Touch ID · 14:40:12 (TTL 4 h)" / "iPhone · …".
    /// Pass `ttlMinutes` for an R2 grant; hours stay the default for other providers.
    static func grantApprovedViaText(
        via: GrantApprovedVia,
        issuedAt: Date,
        ttlHours: Int,
        ttlMinutes: Int? = nil,
        calendar: Calendar = .current
    ) -> String {
        let leg: String
        switch via {
        case .touchID: leg = String(localized: "Touch ID")
        case .iPhone: leg = String(localized: "iPhone")
        }
        let hour = calendar.component(.hour, from: issuedAt)
        let minute = calendar.component(.minute, from: issuedAt)
        let second = calendar.component(.second, from: issuedAt)
        let clock = String(format: "%02d:%02d:%02d", hour, minute, second)
        if let ttlMinutes {
            return String(localized: "\(leg) · \(clock) (TTL \(String(ttlMinutes)) min)")
        }
        return String(localized: "\(leg) · \(clock) (TTL \(String(ttlHours)) h)")
    }

    /// Repository list for detail / approval scope rows.
    static func repositoriesDisplayText(owner: String, repositories: [String]) -> String {
        if repositories == ["*"] {
            return String(localized: "\(owner) / all repositories")
        }
        if repositories.isEmpty {
            return owner
        }
        // Owner/repo names are data — left untranslated on purpose.
        return repositories.map { repo in
            repo.contains("/") ? repo : "\(owner)/\(repo)"
        }.joined(separator: ", ")
    }

    /// Approval panel target scope: `owner / repo`, or `owner / all repositories`.
    static func approvalTargetScopeText(owner: String, repositories: [String]) -> String {
        if repositories == ["*"] {
            return String(localized: "\(owner) / all repositories")
        }
        if repositories.isEmpty {
            return owner
        }
        // Owner/repo names are data — left untranslated on purpose.
        return "\(owner) / \(repositories.joined(separator: ", "))"
    }

    /// Approval panel client line: product key plus display name, no version.
    /// Product and client names are data — left untranslated on purpose.
    static func approvalClientLine(product: String, clientName: String) -> String {
        "\(product) (\(clientName))"
    }

    /// Footer left line (/ Stitch 2e): "N active grant(s)" with optional
    /// "(G GitHub, I Infisical, K Kubernetes, R R2)" and optional " · Policy ceiling H h".
    /// Provider counts omit a zero side. Singular when count == 1.
    static func activeGrantsFooterLine(
        count: Int,
        policyCeilingHours: Int?,
        githubCount: Int = 0,
        infisicalCount: Int = 0,
        kubernetesCount: Int = 0,
        r2Count: Int = 0
    ) -> String {
        let countPart: String
        if count == 1 {
            countPart = String(localized: "1 active grant")
        } else {
            countPart = String(localized: "\(String(count)) active grants")
        }
        let base: String
        if githubCount > 0 || infisicalCount > 0 || kubernetesCount > 0 || r2Count > 0 {
            var parts: [String] = []
            if githubCount > 0 {
                parts.append(String(localized: "\(String(githubCount)) GitHub"))
            }
            if infisicalCount > 0 {
                parts.append(String(localized: "\(String(infisicalCount)) Infisical"))
            }
            if kubernetesCount > 0 {
                parts.append(String(localized: "\(String(kubernetesCount)) Kubernetes"))
            }
            if r2Count > 0 {
                parts.append(String(localized: "\(String(r2Count)) R2"))
            }
            // Concatenate localized fragments; do not re-localize the assembled line.
            base = "\(countPart) (\(parts.joined(separator: ", ")))"
        } else {
            base = countPart
        }
        guard let hours = policyCeilingHours else { return base }
        return String(localized: "\(base) · Policy ceiling \(String(hours)) h")
    }

    /// Provider chip / badge label for a live grant.
    static func grantProviderBadge(_ provider: AuditProvider) -> String {
        switch provider {
        case .github: return String(localized: "GitHub")
        case .infisical: return String(localized: "Infisical")
        case .kubernetes: return String(localized: "Kubernetes")
        case .r2: return String(localized: "AWS")
        case .wallet: return String(localized: "Wallet")
        case .kv: return String(localized: "KV")
        }
    }

    /// Status strip: "Relays: 1 Mac" / "Relays: N Macs". Caller hides the item when count is 0.
    static func relaysStatusLine(pairedCount: Int) -> String {
        if pairedCount == 1 {
            return String(localized: "Relays: 1 Mac")
        }
        return String(localized: "Relays: \(String(pairedCount)) Macs")
    }

    /// Grant row host segment from ``GrantsHostLabel``: "via <name>", "This Mac", or "Removed Mac".
    static func grantHostViaText(_ label: GrantsHostLabel) -> String {
        switch label {
        case .thisMac:
            return String(localized: "This Mac")
        case .relay(let name):
            return String(localized: "via \(name)")
        case .removedMac:
            return String(localized: "Removed Mac")
        }
    }

    /// Recent / relay-Mac primary name for a host label.
    static func macHostDisplayName(_ label: GrantsHostLabel) -> String {
        switch label {
        case .thisMac:
            return String(localized: "This Mac")
        case .relay(let name):
            return name
        case .removedMac:
            return String(localized: "Removed Mac")
        }
    }

    /// Grant row title-line trail: "<client key> · via <relay>|This Mac|Removed Mac · Expires HH:mm".
    /// Client product key is data — left untranslated on purpose. Live-grant rows use
    /// ``grantRowClientExpiresLine`` instead (no Mac clause, 2026-12-07).
    static func grantRowClientHostExpiresLine(
        clientProduct: String,
        hostLabel: GrantsHostLabel,
        expiresAt: Date,
        calendar: Calendar = .current
    ) -> String {
        "\(clientProduct) · \(grantHostViaText(hostLabel)) · \(expiresClockText(at: expiresAt, calendar: calendar))"
    }

    /// Live-grant row title-line trail: "<client key> · Expires HH:mm" (2026-12-07).
    /// One login covers every Mac; the row must not claim one. Not localized (same as the
    /// host-aware neighbour).
    static func grantRowClientExpiresLine(
        clientProduct: String,
        expiresAt: Date,
        calendar: Calendar = .current
    ) -> String {
        "\(clientProduct) · \(expiresClockText(at: expiresAt, calendar: calendar))"
    }

    /// Infisical grant second line: "<host> · N h login". Host is data.
    static func infisicalGrantHostLoginLine(host: String, ttlHours: Int) -> String {
        String(localized: "\(host) · \(String(ttlHours)) h login")
    }

    /// Connected Relay Macs subtitle: "N active grant(s) · Last request Xs ago" or "· Paired".
    static func connectedRelaySubtitle(
        activeGrantCount: Int,
        lastRequestAt: Date?,
        now: Date
    ) -> String {
        let grantsPart: String
        if activeGrantCount == 1 {
            grantsPart = String(localized: "1 active grant")
        } else {
            grantsPart = String(localized: "\(String(activeGrantCount)) active grants")
        }
        if let lastRequestAt {
            let elapsed = elapsedTimeText(since: lastRequestAt, now: now)
            return "\(grantsPart) · \(String(localized: "Last request \(elapsed) ago"))"
        }
        return "\(grantsPart) · \(String(localized: "Paired"))"
    }

    /// Gate recent-row primary: "<mac> · <client>". Names are data.
    static func gateRecentPrimaryLine(macName: String, clientProduct: String) -> String {
        "\(macName) · \(clientProduct)"
    }

    /// Gate recent-row detail: "github · <target>" / "infisical · <target>" (/ Stitch 2e).
    /// Drops the `_token` suffix; unknown ops pass through. Target is data.
    static func gateRecentDetailLine(op: String, target: String) -> String {
        let short: String
        switch op {
        case AgentOp.infisicalToken, AgentOp.infisicalSecrets: short = "infisical"
        case AgentOp.githubToken: short = "github"
        case AgentOp.awsCredential: short = "aws-credential"
        case AgentOp.walletAddress: short = "wallet-address"
        case AgentOp.walletSend: short = "wallet-send"
        case AgentOp.kvEnv: short = "kv-env"
        default:
            if op.hasSuffix("_token") {
                short = String(op.dropLast("_token".count))
            } else {
                short = op
            }
        }
        return "\(short) · \(target)"
    }

    /// Permission chip label: "contents: write" (Stitch `name: level`).
    /// GitHub permission name/level are data — left untranslated on purpose.
    static func permissionChipText(name: String, level: String) -> String {
        "\(name): \(level)"
    }

    /// Mode label for Settings: Touch ID or iPhone.
    static func atRestModeLabel(_ mode: VaultAtRestMode) -> String {
        switch mode {
        case .biometric: return String(localized: "Touch ID")
        case .phoneSealed: return String(localized: "iPhone")
        }
    }

    /// One-line status after a successful import (bits, fingerprint, date).
    static func importSuccessLine(_ record: GitHubAppRecord) -> String {
        let meta = keyMetadataLine(
            bits: record.keyBits,
            fingerprint: record.keyFingerprintSHA256,
            importedAt: record.keyImportedAt
        )
        return String(localized: "Imported \(record.displayName). \(meta)")
    }

    /// Sheet title and grant row for an Infisical identity: "Infisical · <display name>".
    static func infisicalIdentityLabel(_ displayName: String) -> String {
        "Infisical · \(displayName)"
    }

    /// Grant detail / sheet title for a Kubernetes cluster: "Kubernetes · <alias>".
    static func kubernetesClusterLabel(_ alias: String) -> String {
        "Kubernetes · \(alias)"
    }

    /// Grant detail / sheet title for an AWS profile: "AWS · <alias>".
    static func r2ProfileLabel(_ alias: String) -> String {
        "AWS · \(alias)"
    }

    static func walletLabel(_ alias: String) -> String {
        "Wallet · \(alias)"
    }

    /// Grant detail headline for a KV grant; `name` is the source name.
    static func kvGrantLabel(_ name: String) -> String {
        "KV · \(name)"
    }

    /// Sources list subtitle for a GitHub App: App ID and optional key bits.
    static func githubSourceSubtitle(app: GitHubAppRecord, checkedAt: Date?) -> String {
        var parts: [String] = [String(localized: "App ID \(app.appID)")]
        if let bits = app.keyBits {
            parts.append(String(localized: "RSA \(String(bits))"))
        }
        if let checkedAt {
            parts.append(
                String(localized: "Checked \(checkedAt.formatted(date: .omitted, time: .shortened))")
            )
        }
        return parts.joined(separator: " · ")
    }

    /// Scope line on a Kubernetes grant row and grant detail.
    static func kubernetesGrantScopeLine(namespace: String, serviceAccount: String) -> String {
        loginKubernetesCoversLine(namespace: namespace, serviceAccount: serviceAccount)
    }

    /// Scope line on an Infisical login sheet and grant detail. One catalog key.
    static func infisicalFullAccessScope() -> String {
        String(localized: "Full access of this machine identity")
    }

    /// Settings › Infisical: import date under the host.
    static func infisicalImportedLine(at date: Date) -> String {
        let importedText = date.formatted(date: .abbreviated, time: .omitted)
        return String(localized: "Imported \(importedText)")
    }

    /// One-line status after a successful Infisical identity import.
    static func infisicalImportSuccessLine(_ record: InfisicalIdentityRecord) -> String {
        String(localized: "Imported \(record.displayName).")
    }

    /// Owner-facing sentence for Infisical import / remove failures.
    static func infisicalErrorSentence(_ error: Error) -> String {
        if let parse = error as? InfisicalHost.ParseError {
            switch parse {
            case .empty:
                return String(localized: "Enter an Infisical host URL.")
            case .malformed:
                return String(localized: "That Infisical host URL is not valid.")
            case .notHTTPS:
                return String(localized: "Infisical host must use https.")
            case .missingHost:
                return String(localized: "Infisical host URL needs a host name.")
            case .userInfoForbidden:
                return String(localized: "Infisical host must not include a username or password.")
            case .queryOrFragmentForbidden:
                return String(localized: "Infisical host must not include a query or fragment.")
            }
        }
        if let validation = error as? InfisicalCredential.ValidationError {
            switch validation {
            case .emptyClientId:
                return String(localized: "Enter the Infisical client ID.")
            case .emptyClientSecret:
                return String(localized: "Enter the Infisical client secret.")
            }
        }
        if case VaultError.invalidConfig = error {
            return String(localized: "The alias is at most 100 characters, with no control characters.")
        }
        if case VaultError.notConfigured = error {
            return String(localized: "That Infisical identity is not in the list.")
        }
        if case CredentialRenameError.aliasInUse = error {
            return String(localized: "Another identity already has that name.")
        }
        // no_biometry / cancelled / keychain / entitlement: same Settings sentences as GitHub import.
        return vaultErrorSentence(error)
    }

    /// Compact "repos · permissions" line for a grant or pending request.
    static func scopeText(repositories: [String], permissions: [String: String]) -> String {
        let repos: String
        if repositories == ["*"] {
            repos = String(localized: "all repositories")
        } else if repositories.isEmpty {
            repos = String(localized: "no repositories")
        } else {
            // Repository names are data — left untranslated on purpose.
            repos = repositories.joined(separator: ", ")
        }
        // Permission keys/levels are GitHub data — left untranslated on purpose.
        let access = permissions.keys.sorted().map { key in
            "\(key): \(permissions[key] ?? "")"
        }.joined(separator: ", ")
        if access.isEmpty {
            return repos
        }
        return "\(repos) · \(access)"
    }

    /// Ensures an 8-digit pairing code is shown as "dddd dddd". Already spaced codes pass through.
    /// Pairing code digits are data — left untranslated on purpose.
    static func formatPairingCode(_ code: String) -> String {
        let digits = code.filter(\.isNumber)
        guard digits.count == 8 else { return code }
        let start = digits.index(digits.startIndex, offsetBy: 4)
        return "\(digits[..<start]) \(digits[start...])"
    }


    /// Settings GitHub Apps row: "App ID 948210".
    static func appIDLabel(_ appID: String) -> String {
        String(localized: "App ID \(appID)")
    }

    /// Menu End item title: "End Claude Code · acme-org — 2h 18m" (NSMenu cannot right-align time).
    static func menuEndGrantTitle(clientName: String, owner: String, remaining: String) -> String {
        String(localized: "End \(clientName) · \(owner) — \(remaining)")
    }

    /// Grants Settings policy caption: "Policy ceiling 8 h; default request TTL 4 h clamped to this range."
    static func grantTTLPolicyCaption(policyCeilingHours: Int, defaultHours: Int) -> String {
        String(localized: "Policy ceiling \(String(policyCeilingHours)) h; default request TTL \(String(defaultHours)) h clamped to this range.")
    }

    /// iPhone Settings section title: "Paired iPhones (2 of 5)".
    static func pairedPhonesHeader(count: Int, maximum: Int) -> String {
        String(localized: "Paired iPhones (\(String(count)) of \(String(maximum)))")
    }

    /// Remote Macs row caption: "Paired Dec 3, 2026".
    static func remoteMacPairedDateLine(_ pairedAt: Date) -> String {
        let date = pairedAt.formatted(date: .abbreviated, time: .omitted)
        return String(localized: "Paired \(date)")
    }

    /// Login / elevation caller line when the request arrived via a paired relay.
    static func relayedFromLine(_ relayHost: String) -> String {
        String(localized: "From \(relayHost)")
    }

    /// Login header relay subtitle under "Log in to <owner>".
    static func loginHeaderFromRelaySubtitle(_ relayHost: String) -> String {
        String(localized: "from \(relayHost)")
    }

    /// Elevated header prefix; relay name truncates after it.
    static func elevatedHeaderFromPrefix() -> String {
        String(localized: "Elevated access requested from")
    }

    /// Comparison countdown with tries: "Answer within 45 s. Tries left: 3."
    static func pairingAnswerWithTriesLine(seconds: Int, remainingAttempts: Int) -> String {
        String(localized: "Answer within \(String(seconds)) s. Tries left: \(String(remainingAttempts)).")
    }

    /// MCP tools section caption: "2 tools".
    static func mcpToolsCountCaption(_ count: Int) -> String {
        String(localized: "\(String(count)) tools")
    }

    /// Hours value next to a Settings stepper: "6 h".
    static func hoursValueText(_ hours: Int) -> String {
        String(localized: "\(String(hours)) h")
    }


    /// Sealed Keys / idle row mono label: "App 948210".
    static func sealedAppIDText(_ appID: String) -> String {
        String(localized: "App \(appID)")
    }

    /// Sealed Keys section title: "Sealed Keys (3)".
    static func sealedKeysHeader(count: Int) -> String {
        String(localized: "Sealed Keys (\(String(count)))")
    }

    /// Relative check clock for Settings: "today, 14:32" same calendar day, else "Nov 30, 18:05".
    /// Pass a fixed `calendar`, `timeZone` via that calendar, and `en_US` locale in tests.
    static func checkedWhenText(
        at date: Date,
        now: Date = Date(),
        calendar: Calendar = .current,
        locale: Locale = Locale(identifier: "en_US")
    ) -> String {
        let time = Self.checkedClockFormatter(calendar: calendar, locale: locale).string(from: date)
        if calendar.isDate(date, inSameDayAs: now) {
            return String(localized: "today, \(time)")
        }
        let day = Self.checkedDayFormatter(calendar: calendar, locale: locale).string(from: date)
        // Day and clock already come from locale-aware DateFormatters; join is punctuation only.
        return "\(day), \(time)"
    }

    /// Check report caption: "Checked today, 14:32 · No token values shown".
    /// NBSP inside each `·` segment so "Checked <when>" stays on one line.
    static func checkedReportCaption(
        at date: Date,
        now: Date = Date(),
        calendar: Calendar = .current,
        locale: Locale = Locale(identifier: "en_US")
    ) -> String {
        [
            asUnbreakableSegment(
                String(localized: "Checked \(checkedWhenText(at: date, now: now, calendar: calendar, locale: locale))")
            ),
            asUnbreakableSegment(String(localized: "No token values shown")),
        ].joined(separator: " · ")
    }

    /// Key metadata line with optional " · Checked …" suffix when a stored check exists.
    static func keyMetadataLine(
        bits: Int?,
        fingerprint: String?,
        importedAt: Date?,
        checkedAt: Date?,
        now: Date = Date(),
        calendar: Calendar = .current,
        locale: Locale = Locale(identifier: "en_US")
    ) -> String {
        var line = keyMetadataLine(bits: bits, fingerprint: fingerprint, importedAt: importedAt)
        if let checkedAt {
            line += " · " + asUnbreakableSegment(
                String(localized: "Checked \(checkedWhenText(at: checkedAt, now: now, calendar: calendar, locale: locale))")
            )
        }
        return line
    }

    // MARK: relay main window

    /// Provider chip on a waiting / recent row from the forwarded op.
    static func relayProviderLabel(op: String) -> String {
        switch op {
        case AgentOp.infisicalToken, AgentOp.infisicalSecrets: return String(localized: "Infisical")
        case AgentOp.kubernetesToken: return String(localized: "Kubernetes")
        case AgentOp.awsCredential: return String(localized: "AWS")
        case AgentOp.walletAddress, AgentOp.walletSend: return String(localized: "Wallet")
        case AgentOp.kvEnv: return String(localized: "KV")
        default: return String(localized: "GitHub")
        }
    }

    /// Client product key (`claude`) when the wire identity maps to a known agent CLI; else the
    /// display name. Data — left untranslated on purpose.
    static func relayClientLabel(identity: RelayWireIdentity) -> String {
        guard let peer = RelayBrokerBridge.peer(from: identity) else {
            return identity.displayName
        }
        return ClientProduct.displayKey(for: peer.client)
    }

    /// Grant caller class for the logins list: AI agents vs Unattributed.
    static func relayCallerClassLabel(clientProduct: String) -> String {
        if ClientProduct.policyKeyByAgentCLI.values.contains(clientProduct) {
            return String(localized: "AI agents")
        }
        return String(localized: "Unattributed")
    }

    /// Request summary for a forwarded token op. Soft-parses args so a malformed packet
    /// still yields a short line instead of crashing the log.
    static func relayRequestSummary(op: String, args: Data?) -> String {
        let object = RelayBrokerBridge.args(from: args) ?? [:]
        switch op {
        case AgentOp.githubToken:
            return relayGitHubRequestSummary(object)
        case AgentOp.repositories:
            if case .string(let owner)? = object["owner"], !owner.isEmpty {
                return owner
            }
            return op
        case AgentOp.infisicalToken, AgentOp.infisicalSecrets:
            return relayInfisicalRequestSummary(object)
        case AgentOp.kubernetesToken:
            return relayKubernetesRequestSummary(object)
        case AgentOp.walletAddress, AgentOp.walletSend:
            if case .string(let value)? = object["wallet"] {
                let selector = value.trimmingCharacters(in: .whitespacesAndNewlines)
                if !selector.isEmpty { return selector }
            }
            return String(localized: "default")
        case AgentOp.kvEnv:
            // Source name or uid only; the args carry key names, never a value.
            for field in ["source", "uid"] {
                if case .string(let value)? = object[field], !value.isEmpty { return value }
            }
            return op
        case AgentOp.awsCredential:
            // Profile name or uid only; the args never carry a credential.
            for field in ["profile", "uid"] {
                if case .string(let value)? = object[field], !value.isEmpty { return value }
            }
            return op
        default:
            return op
        }
    }

    /// GitHub: `"<repo(s)> · <perm: level, …>"` or `"all repositories of <owner>"`.
    static func relayGitHubRequestSummary(_ args: [String: AgentJSON]) -> String {
        let owner: String
        if case .string(let value)? = args["owner"], !value.isEmpty {
            owner = value
        } else {
            owner = String(localized: "unknown owner")
        }
        let repos: [String]?
        if case .string(let repo)? = args["repo"], !repo.isEmpty {
            repos = [repo]
        } else if case .array(let list)? = args["repos"] {
            let names = list.compactMap { item -> String? in
                guard case .string(let name) = item, !name.isEmpty else { return nil }
                return name
            }
            repos = names.isEmpty ? nil : names
        } else {
            repos = nil
        }
        var permissions: [String: String] = [:]
        if case .object(let perms)? = args["permissions"] {
            for (key, value) in perms {
                if case .string(let level) = value { permissions[key] = level }
            }
        }
        if repos == nil {
            return String(localized: "all repositories of \(owner)")
        }
        let repoText = repos!.joined(separator: ", ")
        let access = permissions.keys.sorted().map { key in
            "\(key): \(permissions[key] ?? "")"
        }.joined(separator: ", ")
        if access.isEmpty {
            return repoText
        }
        return "\(repoText) · \(access)"
    }

    /// Infisical request summary: identity selector or `"default"`. The provider chip / recent
    /// prefix already say Infisical, so this line must not repeat it.
    static func relayInfisicalRequestSummary(_ args: [String: AgentJSON]) -> String {
        if case .string(let value)? = args["identity"] {
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }
        return String(localized: "default")
    }

    /// Kubernetes request summary: cluster selector or `"default"`.
    static func relayKubernetesRequestSummary(_ args: [String: AgentJSON]) -> String {
        if case .string(let value)? = args["cluster"] {
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }
        return String(localized: "default")
    }

    /// Recent-row detail: lowercase provider or wallet operation · summary.
    static func relayRecentDetailLine(op: String, summary: String) -> String {
        let provider: String
        switch op {
        case AgentOp.infisicalToken, AgentOp.infisicalSecrets: provider = "infisical"
        case AgentOp.kubernetesToken: provider = "kubernetes"
        case AgentOp.kvEnv: provider = "kv"
        case AgentOp.awsCredential: provider = "aws"
        case AgentOp.walletAddress, AgentOp.walletSend:
            return gateRecentDetailLine(op: op, target: summary)
        default: provider = "github"
        }
        return "\(provider) · \(summary)"
    }

    /// Elapsed since `start`. Same unit strings as ``remainingTimeText`` (`12s`, `2h 15m`).
    static func elapsedTimeText(since start: Date, now: Date) -> String {
        let seconds = max(0, Int(now.timeIntervalSince(start).rounded(.down)))
        if seconds == 0 {
            return String(localized: "\(String(0))s")
        }
        return remainingTimeText(until: now.addingTimeInterval(TimeInterval(seconds)), now: now)
    }

    /// Recent-row clock: "HH:mm" (24-hour, zero-padded). Data layout — digits only.
    static func clockTimeText(at date: Date, calendar: Calendar = .current) -> String {
        let hour = calendar.component(.hour, from: date)
        let minute = calendar.component(.minute, from: date)
        return String(format: "%02d:%02d", hour, minute)
    }

    /// Outcome badge copy for a finished forwarded call.
    static func relayOutcomeLabel(_ outcome: RelayCallOutcome) -> String {
        switch outcome {
        case .served: return String(localized: "Served")
        case .denied: return String(localized: "Denied")
        case .gateUnreachable: return String(localized: "Gate unreachable")
        case .error: return String(localized: "Error")
        }
    }

    /// Plain-words "Served" line for request detail.
    static func recentRequestServedHowLabel(_ servedHow: RecentRequestServedHow) -> String {
        switch servedHow {
        case .approvedByPerson:
            return String(localized: "Approved by you")
        case .servedUnderExistingGrant:
            return String(localized: "Served under an existing grant without a prompt")
        case .tokenReusedFromCache:
            return String(localized: "Token reused from cache")
        case .denied:
            return String(localized: "Denied")
        case .timedOut:
            return String(localized: "Timed out")
        case .failed:
            return String(localized: "Failed")
        }
    }

    /// Login / elevation chip for request detail.
    static func recentRequestTierLabel(_ tier: GrantTier) -> String {
        switch tier {
        case .login: return String(localized: "Login")
        case .elevation: return String(localized: "Elevation")
        }
    }

    /// Top-bar title when paired: "Relay → <gate name>".
    static func relayPairedTitle(gateName: String) -> String {
        String(localized: "Relay → \(gateName)")
    }

    /// Reachability pill copy. Unpaired uses a separate empty state.
    static func relayReachabilityLabel(_ reachability: RelayClientCoordinator.Reachability) -> String {
        switch reachability {
        case .unpaired: return String(localized: "Not paired")
        case .connecting: return String(localized: "Connecting…")
        case .connected: return String(localized: "Connected")
        case .unreachable: return String(localized: "Unreachable")
        }
    }

    /// U+00A0 inside a `·`-separated segment so wrapping happens only at the separator.
    private static func asUnbreakableSegment(_ text: String) -> String {
        text.replacingOccurrences(of: " ", with: "\u{00A0}")
    }

    private static func checkedClockFormatter(calendar: Calendar, locale: Locale) -> DateFormatter {
        let formatter = DateFormatter()
        formatter.calendar = calendar
        formatter.locale = locale
        formatter.timeZone = calendar.timeZone
        formatter.dateFormat = "HH:mm"
        return formatter
    }

    private static func checkedDayFormatter(calendar: Calendar, locale: Locale) -> DateFormatter {
        let formatter = DateFormatter()
        formatter.calendar = calendar
        formatter.locale = locale
        formatter.timeZone = calendar.timeZone
        formatter.dateFormat = "MMM d"
        return formatter
    }
}
