import Foundation
import Testing
@testable import Gate425

struct UIFormattingTests {
    @Test func grantsPaginationUsesFilteredPageBounds() {
        let grants = GrantsPage(itemCount: 12, pageSize: 5, requestedIndex: 1)
        #expect(grants.count == 3)
        #expect(grants.range == 5..<10)

        let requests = GrantsPage(itemCount: 20, pageSize: 10, requestedIndex: 1)
        #expect(requests.count == 2)
        #expect(requests.range == 10..<20)

        let afterExpiry = GrantsPage(itemCount: 4, pageSize: 5, requestedIndex: 2)
        #expect(afterExpiry.index == 0)
        #expect(afterExpiry.range == 0..<4)

        let afterFilter = GrantsPage(itemCount: 11, pageSize: 10, requestedIndex: 4)
        #expect(afterFilter.index == 1)
        #expect(afterFilter.range == 10..<11)

        let empty = GrantsPage(itemCount: 0, pageSize: 5, requestedIndex: 1)
        #expect(empty.count == 0)
        #expect(empty.range.isEmpty)
    }

    @Test func remainingTimeTextFormatsHoursMinutesSecondsAndExpired() {
        let now = Date(timeIntervalSince1970: 1_000_000)
        #expect(UIFormatting.remainingTimeText(until: now.addingTimeInterval(2 * 3600 + 15 * 60), now: now) == "2h 15m")
        #expect(UIFormatting.remainingTimeText(until: now.addingTimeInterval(2 * 3600), now: now) == "2h")
        #expect(UIFormatting.remainingTimeText(until: now.addingTimeInterval(45 * 60 + 12), now: now) == "45m 12s")
        #expect(UIFormatting.remainingTimeText(until: now.addingTimeInterval(45 * 60), now: now) == "45m")
        #expect(UIFormatting.remainingTimeText(until: now.addingTimeInterval(12), now: now) == "12s")
        #expect(UIFormatting.remainingTimeText(until: now, now: now) == "expired")
        #expect(UIFormatting.remainingTimeText(until: now.addingTimeInterval(-1), now: now) == "expired")
    }

    @Test func vaultErrorSentenceMapsKnownVaultErrors() {
        #expect(UIFormatting.vaultErrorSentence(VaultError.noBiometry)
            == "This Mac has no Touch ID: pair your iPhone first")
        #expect(UIFormatting.vaultErrorSentence(VaultError.cancelled) == "Import cancelled.")
        #expect(UIFormatting.vaultErrorSentence(VaultError.invalidConfig)
            == "App ID is digits only; the alias is at most 100 characters, no control characters.")
        #expect(UIFormatting.vaultErrorSentence(VaultError.invalidKey(.notPEM))
            == "That file is not a PEM private key.")
        #expect(UIFormatting.vaultErrorSentence(VaultError.invalidKey(.encrypted))
            == "Encrypted PEM keys are not supported: export an unencrypted key.")
        #expect(UIFormatting.vaultErrorSentence(VaultError.invalidKey(.unsupportedType))
            == "Only RSA private keys are supported.")
        #expect(UIFormatting.vaultErrorSentence(VaultError.invalidKey(.malformedDER))
            == "The key file is malformed.")
        #expect(UIFormatting.vaultErrorSentence(VaultError.invalidKey(.keyTooSmall(bits: 1024)))
            == "RSA key is too small (1024 bits).")
        #expect(UIFormatting.vaultErrorSentence(VaultError.invalidKey(.rejectedBySecurity))
            == "macOS rejected this key.")
        #expect(UIFormatting.vaultErrorSentence(VaultError.authorizationRequired)
            == "Touch ID authorization failed.")
        #expect(UIFormatting.vaultErrorSentence(VaultError.missingEntitlement)
            == "This build cannot use the keychain (missing entitlement).")
        #expect(UIFormatting.vaultErrorSentence(VaultError.notConfigured) == "No key imported.")
        #expect(UIFormatting.vaultErrorSentence(VaultError.keychain(errSecItemNotFound))
            == "Keychain could not store or read the key.")
        #expect(UIFormatting.vaultErrorSentence(VaultError.signingFailed) == "The key could not sign.")
        #expect(UIFormatting.vaultErrorSentence(VaultError.keyNotLoaded) == "The key is not loaded.")
        #expect(UIFormatting.vaultErrorSentence(GitHubAppListError.unknownApp) == "That App is not in the list.")
        #expect(UIFormatting.vaultErrorSentence(GitHubAppListError.duplicateAppID)
            == "This App ID is already in the list: use Replace key on it.")
        #expect(UIFormatting.vaultErrorSentence(GitHubAppListError.phoneSealedAppExists)
            == "Only one App can be approved through the iPhone for now.")
        #expect(UIFormatting.vaultErrorSentence(NSError(domain: "test", code: 1)) == "Import failed.")
    }

    @Test func keyMetadataLineUsesUnknownForMissingValues() {
        let nbsp = "\u{00A0}"
        #expect(
            UIFormatting.keyMetadataLine(bits: nil, fingerprint: nil, importedAt: nil)
                == "key:\(nbsp)unknown · SHA256:unknown · imported\(nbsp)unknown"
        )
        let date = Date(timeIntervalSince1970: 1_700_000_000)
        let line = UIFormatting.keyMetadataLine(
            bits: 2048, fingerprint: "abc=", importedAt: date
        )
        #expect(line.hasPrefix("key:\(nbsp)2048-bit · SHA256:abc= · imported\(nbsp)"))
        #expect(!line.contains("unknown"))
        // Segments wrap only at " · ": spaces inside a segment are NBSP.
        for segment in line.components(separatedBy: " · ") {
            #expect(!segment.contains(" "), "segment should use NBSP only: \(segment)")
        }
    }

    @Test func githubAppsStatusLineNamesOneAppOrCountsSeveral() {
        #expect(UIFormatting.githubAppsStatusLine(apps: []) == "No key imported")
        let one = GitHubAppRecord(
            id: UUID(), appID: "1", alias: "work", atRestMode: .biometric,
            keychainAccount: GitHubAppRecord.legacyBiometricAccount
        )
        #expect(UIFormatting.githubAppsStatusLine(apps: [one]) == "work")
        let two = GitHubAppRecord(
            id: UUID(), appID: "2", alias: nil, atRestMode: .biometric,
            keychainAccount: GitHubAppRecord.keychainAccount(for: UUID(), mode: .biometric)
        )
        #expect(UIFormatting.githubAppsStatusLine(apps: [one, two]) == "2 GitHub Apps")
    }

    @Test func countdownSecondsTextShowsWholeSecondsOrExpired() {
        let now = Date(timeIntervalSince1970: 1_000_000)
        #expect(UIFormatting.countdownSecondsText(until: now.addingTimeInterval(162), now: now) == "162 s")
        #expect(UIFormatting.countdownSecondsText(until: now.addingTimeInterval(1), now: now) == "1 s")
        #expect(UIFormatting.countdownSecondsText(until: now, now: now) == "expired")
        #expect(UIFormatting.countdownSecondsText(until: now.addingTimeInterval(-1), now: now) == "expired")
    }

    @Test func expiresClockTextUsesLocalHourMinute() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        let date = Date(timeIntervalSince1970: 1_700_000_000) // 2023-11-14 22:13:20 UTC
        #expect(UIFormatting.expiresClockText(at: date, calendar: calendar) == "Expires 22:13")
        #expect(UIFormatting.untilClockText(at: date, calendar: calendar) == "Until 22:13")
    }

    @Test func approvalExpiresPromptAndAutoDenyCopy() {
        #expect(UIFormatting.approvalExpiresPromptLabel(secondsRemaining: 168) == "Expires prompt in 168 s")
        #expect(UIFormatting.approvalExpiresPromptLabel(secondsRemaining: -3) == "Expires prompt in 0 s")
        #expect(UIFormatting.broadGrantSecondsLeftLabel(secondsRemaining: 168) == "168 s left")
        #expect(
            UIFormatting.broadGrantFooterCountdown(secondsRemaining: 168)
                == "Expires prompt in 168 s · Auto-denies on timeout"
        )
        #expect(UIFormatting.broadGrantLimitLabel(seconds: 180) == "180 s limit")
        #expect(
            UIFormatting.approvalTimeoutLabel(
                startedAt: Date(timeIntervalSince1970: 0),
                deadline: Date(timeIntervalSince1970: 180)
            ) == "Expires prompt in 180 s"
        )
        #expect(UIFormatting.approvalAutoDenyText(secondsRemaining: 12) == "Auto-denies on timeout · Esc to deny")
        #expect(
            UIFormatting.approvalTouchIDDescription(ttlHours: 4, owner: "acme")
                == "Unseals key and opens 4 h login for acme."
        )
        #expect(
            UIFormatting.approvalTouchIDDescription(ttlHours: 1, owner: "globex-org")
                == "Unseals key and opens 1 h login for globex-org."
        )
        #expect(
            UIFormatting.loginRequestedByLine(product: "claude", clientName: "Claude Code")
                == "Requested by claude (Claude Code)"
        )
        #expect(
            UIFormatting.loginTargetRepositoryHeadline(owner: "acme", repositories: ["gate425"])
                == (title: "acme / gate425", subtitle: nil)
        )
        #expect(
            UIFormatting.loginTargetRepositoryHeadline(owner: "acme", repositories: ["*"])
                == (title: "acme", subtitle: "All repositories")
        )
        #expect(
            UIFormatting.loginTargetRepositoryHeadline(
                owner: "globex-org",
                repositories: ["a", "b", "c"]
            ) == (title: "globex-org / a, b, c", subtitle: nil)
        )
    }

    @Test func awsApprovalAndTouchIDLabelsUseTheSameEffectiveMinutes() {
        for minutes in [1, 15, 59, 60, 720] {
            let approving = UIFormatting.loginApprovingTitleR2(ttlMinutes: minutes)
            let touchID = UIFormatting.approvalTouchIDDescription(
                ttlHours: 0,
                ttlMinutes: minutes,
                owner: "AWS"
            )
            #expect(approving.contains("\(minutes) min"))
            #expect(touchID == "Unseals key and opens \(minutes) min login for AWS.")
        }

        let fallbackMinutes = R2CredentialMinutes.forApproval(nil)
        #expect(fallbackMinutes == R2CredentialMinutes.defaultMinutes)
        #expect(UIFormatting.loginApprovingTitleR2(ttlMinutes: fallbackMinutes).contains("15 min"))
        #expect(UIFormatting.approvalTouchIDDescription(
            ttlHours: 0,
            ttlMinutes: fallbackMinutes,
            owner: "AWS"
        ) == "Unseals key and opens 15 min login for AWS.")
    }

    @Test func grantDetailFormatting() {
        let id = UUID(uuidString: "9F4A2C1E-0000-4000-8000-000000000001")!
        #expect(UIFormatting.grantIDShortText(id) == "gr_9f4a2c1e")
        let now = Date(timeIntervalSince1970: 1_000_000)
        #expect(
            UIFormatting.grantDetailStatusLine(id: id, expiresAt: now.addingTimeInterval(2 * 3600 + 15 * 60), now: now)
                == "Grant ID gr_9f4a2c1e · Active (2h 15m left)"
        )
        #expect(
            UIFormatting.grantDetailStatusLine(id: id, expiresAt: now, now: now)
                == "Grant ID gr_9f4a2c1e · expired"
        )
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        let issued = Date(timeIntervalSince1970: 1_700_000_000) // 22:13:20 UTC
        #expect(
            UIFormatting.grantApprovedViaText(via: .touchID, issuedAt: issued, ttlHours: 4, calendar: calendar)
                == "Touch ID · 22:13:20 (TTL 4 h)"
        )
        #expect(
            UIFormatting.grantApprovedViaText(via: .iPhone, issuedAt: issued, ttlHours: 2, calendar: calendar)
                == "iPhone · 22:13:20 (TTL 2 h)"
        )
        #expect(
            UIFormatting.repositoriesDisplayText(owner: "globex-org", repositories: ["api-server"])
                == "globex-org/api-server"
        )
        #expect(
            UIFormatting.repositoriesDisplayText(owner: "globex-org", repositories: ["*"])
                == "globex-org / all repositories"
        )
    }

    @Test func ttlHoursPillAndFooterAndFilterLines() {
        #expect(UIFormatting.ttlHoursPillText(4) == "TTL 4 h")
        #expect(UIFormatting.activeGrantsFooterLine(count: 0, policyCeilingHours: nil) == "0 active grants")
        #expect(
            UIFormatting.activeGrantsFooterLine(count: 5, policyCeilingHours: 8)
                == "5 active grants · Policy ceiling 8 h"
        )
        #expect(
            UIFormatting.activeGrantsFooterLine(
                count: 1,
                policyCeilingHours: nil,
                githubCount: 0,
                infisicalCount: 1
            )
                == "1 active grant (1 Infisical)"
        )
        #expect(
            UIFormatting.activeGrantsFooterLine(
                count: 2,
                policyCeilingHours: 8,
                githubCount: 1,
                infisicalCount: 1
            )
                == "2 active grants (1 GitHub, 1 Infisical) · Policy ceiling 8 h"
        )
        #expect(
            UIFormatting.activeGrantsFooterLine(
                count: 3,
                policyCeilingHours: nil,
                githubCount: 1,
                infisicalCount: 1,
                kubernetesCount: 1
            )
                == "3 active grants (1 GitHub, 1 Infisical, 1 Kubernetes)"
        )
        #expect(UIFormatting.grantProviderBadge(.kubernetes) == "Kubernetes")
        #expect(UIFormatting.kubernetesClusterLabel("prod") == "Kubernetes · prod")
        #expect(
            UIFormatting.kubernetesGrantScopeLine(namespace: "agents", serviceAccount: "gate425")
                == "RBAC of ServiceAccount gate425 in agents"
        )
        #expect(UIFormatting.relaysStatusLine(pairedCount: 1) == "Relays: 1 Mac")
        #expect(UIFormatting.relaysStatusLine(pairedCount: 2) == "Relays: 2 Macs")
        #expect(UIFormatting.grantHostViaText(.relay("mac-mini")) == "via mac-mini")
        #expect(UIFormatting.grantHostViaText(.thisMac) == "This Mac")
        #expect(UIFormatting.grantHostViaText(.removedMac) == "Removed Mac")
        #expect(UIFormatting.macHostDisplayName(.removedMac) == "Removed Mac")
        var expiresCalendar = Calendar(identifier: .gregorian)
        expiresCalendar.timeZone = TimeZone(secondsFromGMT: 0)!
        let expiresAt = Date(timeIntervalSince1970: 1_704_067_200) // 2023-12-31 16:00 UTC
        #expect(
            UIFormatting.grantRowClientExpiresLine(
                clientProduct: "claude",
                expiresAt: expiresAt,
                calendar: expiresCalendar
            )
                == "claude · \(UIFormatting.expiresClockText(at: expiresAt, calendar: expiresCalendar))"
        )
        #expect(
            UIFormatting.infisicalGrantHostLoginLine(host: "https://app.infisical.com", ttlHours: 4)
                == "https://app.infisical.com · 4 h login"
        )
        #expect(
            UIFormatting.connectedRelaySubtitle(
                activeGrantCount: 1,
                lastRequestAt: Date(timeIntervalSince1970: 100),
                now: Date(timeIntervalSince1970: 112)
            )
                == "1 active grant · Last request 12s ago"
        )
        #expect(
            UIFormatting.connectedRelaySubtitle(activeGrantCount: 0, lastRequestAt: nil, now: Date())
                == "0 active grants · Paired"
        )
        #expect(
            UIFormatting.gateRecentPrimaryLine(macName: "mac-mini", clientProduct: "claude")
                == "mac-mini · claude"
        )
        #expect(
            UIFormatting.gateRecentDetailLine(op: "github_token", target: "repo1")
                == "github · repo1"
        )
        #expect(
            UIFormatting.gateRecentDetailLine(op: "infisical_token", target: "prod-ci")
                == "infisical · prod-ci"
        )
        #expect(UIFormatting.permissionChipText(name: "contents", level: "write") == "contents: write")
        #expect(BroadGrant.permissionChipText(name: "contents", level: "write") == "contents: write")
    }

    @Test func grantsMacFilterMatchesAllThisMacRelayAndRemovedHost() {
        let relayID = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-000000000001")!
        let paired = [
            PairedRelay(
                relayID: relayID,
                name: "mac-mini",
                trustKey: Data(repeating: 1, count: 32),
                pairedAt: Date(timeIntervalSince1970: 1)
            ),
        ]
        let removedHost = "BBBBBBBB-BBBB-CCCC-DDDD-000000000099"

        #expect(GrantsMacFilter.all.matches(host: nil))
        #expect(GrantsMacFilter.all.matches(host: relayID.uuidString))
        #expect(GrantsMacFilter.all.matches(host: removedHost))

        #expect(GrantsMacFilter.thisMac.matches(host: nil))
        #expect(!GrantsMacFilter.thisMac.matches(host: relayID.uuidString))
        #expect(!GrantsMacFilter.thisMac.matches(host: removedHost))
        #expect(!GrantsMacFilter.thisMac.matches(host: ""))

        #expect(GrantsMacFilter.relay(relayID).matches(host: relayID.uuidString))
        #expect(!GrantsMacFilter.relay(relayID).matches(host: nil))
        #expect(!GrantsMacFilter.relay(relayID).matches(host: removedHost))

        #expect(GrantsMacFilter.hostLabel(host: nil, pairedRelays: paired) == .thisMac)
        #expect(GrantsMacFilter.hostLabel(host: relayID.uuidString, pairedRelays: paired) == .relay("mac-mini"))
        #expect(GrantsMacFilter.hostLabel(host: removedHost, pairedRelays: paired) == .removedMac)
        #expect(GrantsMacFilter.hostLabel(host: "not-a-uuid", pairedRelays: paired) == .removedMac)
    }

    @Test func approvalTargetScopeTextKeepsOwnerForAllRepositories() {
        #expect(
            UIFormatting.approvalTargetScopeText(owner: "globex-org", repositories: ["*"])
                == "globex-org / all repositories"
        )
        #expect(
            UIFormatting.approvalTargetScopeText(owner: "globex-org", repositories: ["infra-tf"])
                == "globex-org / infra-tf"
        )
    }

    @Test func atRestModeLabelAndImportSuccessLine() {
        #expect(UIFormatting.atRestModeLabel(.biometric) == "Touch ID")
        #expect(UIFormatting.atRestModeLabel(.phoneSealed) == "iPhone")
        let record = GitHubAppRecord(
            id: UUID(), appID: "9", alias: "a", atRestMode: .biometric,
            keychainAccount: GitHubAppRecord.legacyBiometricAccount,
            keyFingerprintSHA256: "fp", keyBits: 2048,
            keyImportedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
        let line = UIFormatting.importSuccessLine(record)
        let nbsp = "\u{00A0}"
        #expect(line.hasPrefix("Imported a. key:\(nbsp)2048-bit · SHA256:fp · imported\(nbsp)"))
    }

    @Test func formatPairingCodeSpacesEightDigits() {
        #expect(UIFormatting.formatPairingCode("12345678") == "1234 5678")
        #expect(UIFormatting.formatPairingCode("1234 5678") == "1234 5678")
        #expect(UIFormatting.formatPairingCode("123") == "123")
    }

    @Test func relayedFromAndRemoteMacPairedDateLines() {
        #expect(UIFormatting.relayedFromLine("gate425 on mini") == "From gate425 on mini")
        let date = Date(timeIntervalSince1970: 1_796_083_200)
        let line = UIFormatting.remoteMacPairedDateLine(date)
        #expect(line.hasPrefix("Paired "))
        #expect(!line.contains("From "))
        #expect(UIFormatting.loginHeaderFromRelaySubtitle("gate425 on mini") == "from gate425 on mini")
        #expect(UIFormatting.elevatedHeaderFromPrefix() == "Elevated access requested from")
        #expect(
            UIFormatting.loginApprovingTitle(ttlHours: 4, owner: "acme")
                == "Approving opens a 4 h login for acme"
        )
        #expect(
            UIFormatting.loginApprovingTitleInfisical(ttlHours: 4)
                == "Approving opens a 4 h login for this identity"
        )
        #expect(
            UIFormatting.loginAsksForInfisicalToken()
                == "an access token of this machine identity"
        )
        #expect(
            UIFormatting.loginInfisicalCoversLine()
                == "Full access of this machine identity (set in Infisical)"
        )
        #expect(
            UIFormatting.loginApprovingTitleKubernetes(ttlHours: 4)
                == "Approving opens a 4 h login for this cluster"
        )
        #expect(
            UIFormatting.loginAsksForKubernetesToken()
                == "a short-lived ServiceAccount token"
        )
        #expect(
            UIFormatting.loginKubernetesCoversLine(namespace: "agents", serviceAccount: "gate425")
                == "RBAC of ServiceAccount gate425 in agents"
        )
        let kubernetesRequest = AuthorizationRequest(
            id: UUID(),
            clientProduct: "claude",
            clientName: "Claude Code",
            processChain: "/x/claude",
            agentPID: 1,
            owner: "prod",
            repositories: [],
            permissions: [:],
            ttlHours: 4,
            unverifiedReason: nil,
            subject: .kubernetes(clusterID: UUID()),
            kubernetesAlias: "prod",
            kubernetesServerHost: "k8s.example:6443",
            kubernetesNamespace: "agents",
            kubernetesServiceAccount: "gate425"
        )
        #expect(kubernetesRequest.loginTitleOwner == "Kubernetes · prod")
        #expect(
            UIFormatting.pairingAnswerWithTriesLine(seconds: 45, remainingAttempts: 2)
                == "Answer within 45 s. Tries left: 2."
        )
    }

    @Test func scopeTextJoinsRepositoriesAndPermissions() {
        #expect(UIFormatting.scopeText(repositories: ["*"], permissions: [:]) == "all repositories")
        #expect(
            UIFormatting.scopeText(
                repositories: ["gate425"],
                permissions: ["contents": "write", "metadata": "read"]
            ) == "gate425 · contents: write, metadata: read"
        )
    }

    @Test func menuAndSettingsCaptionHelpersMatchStitchWording() {
        #expect(UIFormatting.appIDLabel("948210") == "App ID 948210")
        #expect(
            UIFormatting.menuEndGrantTitle(
                clientName: "Claude Code",
                owner: "globex-org",
                remaining: "2h 18m"
            ) == "End Claude Code · globex-org — 2h 18m"
        )
        #expect(
            UIFormatting.grantTTLPolicyCaption(policyCeilingHours: 8, defaultHours: 4)
                == "Policy ceiling 8 h; default request TTL 4 h clamped to this range."
        )
        #expect(UIFormatting.pairedPhonesHeader(count: 2, maximum: 5) == "Paired iPhones (2 of 5)")
        #expect(UIFormatting.mcpToolsCountCaption(2) == "2 tools")
        #expect(UIFormatting.hoursValueText(6) == "6 h")
    }

    @Test func checkedWhenTextTodayAndOtherDayWithFixedCalendar() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        let locale = Locale(identifier: "en_US")
        let today = calendar.date(from: DateComponents(
            timeZone: calendar.timeZone, year: 2026, month: 12, day: 2, hour: 14, minute: 32
        ))!
        let now = calendar.date(from: DateComponents(
            timeZone: calendar.timeZone, year: 2026, month: 12, day: 2, hour: 18, minute: 0
        ))!
        #expect(
            UIFormatting.checkedWhenText(at: today, now: now, calendar: calendar, locale: locale)
                == "today, 14:32"
        )
        let earlier = calendar.date(from: DateComponents(
            timeZone: calendar.timeZone, year: 2026, month: 11, day: 30, hour: 18, minute: 5
        ))!
        #expect(
            UIFormatting.checkedWhenText(at: earlier, now: now, calendar: calendar, locale: locale)
                == "Nov 30, 18:05"
        )
        let nbsp = "\u{00A0}"
        #expect(
            UIFormatting.checkedReportCaption(at: today, now: now, calendar: calendar, locale: locale)
                == "Checked\(nbsp)today,\(nbsp)14:32 · No\(nbsp)token\(nbsp)values\(nbsp)shown"
        )
        let line = UIFormatting.keyMetadataLine(
            bits: 2048,
            fingerprint: "abc=",
            importedAt: earlier,
            checkedAt: today,
            now: now,
            calendar: calendar,
            locale: locale
        )
        #expect(line.hasSuffix(" · Checked\(nbsp)today,\(nbsp)14:32"))
        for segment in line.components(separatedBy: " · ") {
            #expect(!segment.contains(" "), "segment should use NBSP only: \(segment)")
        }
        #expect(UIFormatting.sealedAppIDText("948210") == "App 948210")
        #expect(UIFormatting.sealedKeysHeader(count: 3) == "Sealed Keys (3)")
    }

    // MARK: relay summaries

    @Test func relayGitHubRequestSummaryFormatsReposAndOwnerWide() {
        #expect(
            UIFormatting.relayGitHubRequestSummary([
                "owner": .string("acme"),
                "repo": .string("gate425"),
                "permissions": .object(["contents": .string("read")]),
            ]) == "gate425 · contents: read"
        )
        #expect(
            UIFormatting.relayGitHubRequestSummary([
                "owner": .string("acme"),
                "repos": .array([.string("a"), .string("b")]),
                "permissions": .object([
                    "contents": .string("write"),
                    "pull_requests": .string("write"),
                ]),
            ]) == "a, b · contents: write, pull_requests: write"
        )
        #expect(
            UIFormatting.relayGitHubRequestSummary([
                "owner": .string("acme"),
            ]) == "all repositories of acme"
        )
    }

    @Test func relayInfisicalRequestSummaryUsesIdentityOrDefault() {
        #expect(UIFormatting.relayInfisicalRequestSummary(["identity": .string("prod-ci")]) == "prod-ci")
        #expect(UIFormatting.relayInfisicalRequestSummary([:]) == "default")
        #expect(UIFormatting.relayInfisicalRequestSummary(["identity": .string("  ")]) == "default")
        #expect(
            UIFormatting.relayRecentDetailLine(op: AgentOp.infisicalToken, summary: "prod-ci")
                == "infisical · prod-ci"
        )
    }

    @Test func relayKubernetesRequestSummaryUsesClusterOrDefault() {
        #expect(UIFormatting.relayKubernetesRequestSummary(["cluster": .string("prod")]) == "prod")
        #expect(UIFormatting.relayKubernetesRequestSummary([:]) == "default")
        #expect(UIFormatting.relayKubernetesRequestSummary(["cluster": .string("  ")]) == "default")
        #expect(
            UIFormatting.relayRecentDetailLine(op: AgentOp.kubernetesToken, summary: "prod")
                == "kubernetes · prod"
        )
        #expect(UIFormatting.relayProviderLabel(op: AgentOp.kubernetesToken) == "Kubernetes")
        #expect(
            UIFormatting.relayRecentDetailLine(
                op: AgentOp.githubToken, summary: "gate425 · contents: read"
            ) == "github · gate425 · contents: read"
        )
    }

    @Test func relayClientAndCallerClassLabels() {
        let claude = RelayWireIdentity(
            key: "k", kind: "agentCLI", displayName: "Claude Code", detail: nil, pid: nil
        )
        #expect(UIFormatting.relayClientLabel(identity: claude) == "claude")
        #expect(UIFormatting.relayCallerClassLabel(clientProduct: "claude") == "AI agents")
        #expect(UIFormatting.relayCallerClassLabel(clientProduct: "unattributed") == "Unattributed")
        #expect(UIFormatting.relayProviderLabel(op: AgentOp.githubToken) == "GitHub")
        #expect(UIFormatting.relayProviderLabel(op: AgentOp.infisicalToken) == "Infisical")
        #expect(UIFormatting.relayOutcomeLabel(.served) == "Served")
        #expect(UIFormatting.relayOutcomeLabel(.denied) == "Denied")
        #expect(UIFormatting.relayOutcomeLabel(.gateUnreachable) == "Gate unreachable")
        #expect(UIFormatting.relayOutcomeLabel(.error) == "Error")
        #expect(UIFormatting.relayPairedTitle(gateName: "gate425 on m4a4") == "Relay → gate425 on m4a4")
        #expect(
            UIFormatting.relayReachabilityLabel(.connecting) == "Connecting…"
        )
        let start = Date(timeIntervalSince1970: 1_000_000)
        #expect(UIFormatting.elapsedTimeText(since: start, now: start.addingTimeInterval(12)) == "12s")
        #expect(UIFormatting.clockTimeText(
            at: start,
            calendar: {
                var calendar = Calendar(identifier: .gregorian)
                calendar.timeZone = TimeZone(secondsFromGMT: 0)!
                return calendar
            }()
        ) == "13:46")
    }
}
