import Foundation
import LocalAuthentication
import Testing
@testable import Gate425

/// Broker: product mapping, grant key (caller class + tier), login vs elevation,
/// coalescing, revocation, audit, TTL, catalog, App selection.
/// Every collaborator is a fake: authorizer, clock, key source, minter, audit sink.
struct BrokerTests {
    // MARK: - Product mapping and grant key

    @Test func productMappingTable() {
        #expect(ClientProduct.policyKey(for: Self.claude) == "claude")
        #expect(ClientProduct.policyKey(for: Self.grok) == "grok")
        #expect(ClientProduct.policyKey(for: Self.agent("Codex", "/opt/codex")) == "codex")
        #expect(ClientProduct.policyKey(for: Self.agent("Cursor Agent", "/opt/cursor-agent")) == "cursor")
        #expect(ClientProduct.policyKey(for: Self.agent("Gemini CLI", "/opt/gemini")) == "gemini")
        // A display name only counts on an agent-CLI identity: argv[0] can say anything.
        let impostor = AgentClientIdentity(key: "executable:/tmp/x", kind: .executable, displayName: "Claude Code", detail: nil)
        #expect(ClientProduct.policyKey(for: impostor) == nil)
        let app = AgentClientIdentity(key: "app:/Applications/Cursor.app", kind: .application, displayName: "Cursor", detail: nil)
        #expect(ClientProduct.policyKey(for: app) == nil)
        #expect(ClientProduct.policyKey(for: .unattributed(pid: 42, startTime: 7)) == nil)
        #expect(ClientProduct.policyKey(for: Self.agent("Not A Known CLI", "/opt/x")) == nil)
    }

    @Test func everyKnownAgentCLIHasAProduct() {
        for cli in AgentClientClassifier.knownAgentCLIs {
            #expect(ClientProduct.policyKeyByAgentCLI[cli.displayName] != nil, "\(cli.displayName) has no policy key")
        }
        #expect(Set(ClientProduct.policyKeyByAgentCLI.values).count == ClientProduct.policyKeyByAgentCLI.count)
    }

    @Test func grantKeyIsSubjectAndTier() {
        let otherClaudeInstall = Self.agent("Claude Code", "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli")
        #expect(
            GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .login)
                == GrantKey.make(for: otherClaudeInstall, githubOwner: "ACME", tier: .login)
        )
        // Same owner + tier: claude, grok, and unattributed (any pid) are one key.
        #expect(
            GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .login)
                == GrantKey.make(for: Self.grok, githubOwner: "acme", tier: .login)
        )
        #expect(
            GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .login)
                != GrantKey.make(for: Self.claude, githubOwner: "other", tier: .login)
        )
        #expect(
            GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .login)
                != GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .elevation)
        )
        let first = AgentClientIdentity.unattributed(pid: 10, startTime: 1)
        let second = AgentClientIdentity.unattributed(pid: 11, startTime: 1)
        let reused = AgentClientIdentity.unattributed(pid: 10, startTime: 2)
        #expect(
            GrantKey.make(for: first, githubOwner: "acme", tier: .login)
                == GrantKey.make(for: second, githubOwner: "acme", tier: .login)
        )
        #expect(
            GrantKey.make(for: first, githubOwner: "acme", tier: .login)
                == GrantKey.make(for: reused, githubOwner: "acme", tier: .login)
        )
        #expect(
            GrantKey.make(for: first, githubOwner: "acme", tier: .login)
                == GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .login)
        )
    }

    @Test func grantKeyGainsAppWhenNamed() {
        let unbound = GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .login)
        let appA = GrantKey.make(for: Self.claude, githubOwner: "acme", appID: "111", tier: .login)
        let appB = GrantKey.make(for: Self.claude, githubOwner: "acme", appID: "222", tier: .login)
        #expect(unbound != appA)
        #expect(appA != appB)
        #expect(appA == GrantKey.make(for: Self.claude, githubOwner: "ACME", appID: "111", tier: .login))
        #expect(
            appA != GrantKey.make(for: Self.claude, githubOwner: "acme", appID: "111", tier: .elevation)
        )
    }

    @Test func grantKeySameLocalAndAnyRelayHost() {
        let relayA = UUID().uuidString
        let relayB = UUID().uuidString
        let local = GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .login)
        let relayed = GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .login, host: relayA)
        let otherHost = GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .login, host: relayB)
        let unattributed = AgentClientIdentity.unattributed(pid: 9, startTime: 1)
        let unattributedLocal = GrantKey.make(for: unattributed, githubOwner: "acme", tier: .login)
        let unattributedRelayed = GrantKey.make(for: unattributed, githubOwner: "acme", tier: .login, host: relayA)
        #expect(local == relayed)
        #expect(relayed == otherHost)
        #expect(unattributedLocal == unattributedRelayed)
        #expect(unattributedLocal == local)
        #expect(!relayed.belongsToHost(relayA))
        #expect(!relayed.belongsToHost(relayB))
        #expect(!local.belongsToHost(relayA))
        #expect(!unattributedRelayed.belongsToHost(relayA))
        #expect(local.host == nil)
        #expect(relayed.host == nil)
    }

    @Test func sameSubjectDifferentRelayIDsShareOneKey() {
        let idA = UUID().uuidString
        let idB = UUID().uuidString
        let keyA = GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .login, host: idA)
        let keyB = GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .login, host: idB)
        #expect(keyA == keyB)
        #expect(!keyA.belongsToHost(idA))
        #expect(!keyA.belongsToHost(idB))
    }

    @Test func grantKeyGitHubStringsStayByteIdentical() {
        #expect(
            GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .login).rendered
                == "github:acme|tier:login"
        )
        #expect(
            GrantKey.make(for: Self.claude, githubOwner: "acme", appID: "111", tier: .login, host: "HOST").rendered
                == "github:acme|app:111|tier:login"
        )
        let id = Self.identityA
        #expect(
            GrantKey.make(for: Self.claude, subject: .infisical(identityID: id), tier: .elevation).rendered
                == "infisical:\(id.uuidString.lowercased())|tier:login"
        )
        #expect(
            GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .elevation).rendered
                == "github:acme|tier:elevation"
        )
    }

    @Test func endGrantsForHostLeavesSharedLogin() async throws {
        let relayID = UUID().uuidString
        let h = BrokerHarness()
        _ = try await h.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: "gate425", repos: nil,
                permissions: ["contents": .read], ttlHours: nil
            ),
            reason: "local",
            peer: Self.claudePeer
        ).get()
        _ = try await h.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: "gate425", repos: nil,
                permissions: ["contents": .read], ttlHours: nil
            ),
            reason: "relayed",
            peer: Self.claudePeer,
            host: relayID,
            relayName: "mini"
        ).get()
        #expect(await h.broker.snapshot().grants.count == 1)
        await h.broker.endGrants(forHost: relayID)
        let remaining = await h.broker.snapshot().grants
        #expect(remaining.count == 1)
        #expect(remaining.first?.clientProduct == "claude")
        let localStatus = await h.broker.status(for: Self.claude)
        #expect(localStatus.count == 1)
        let relayStatus = await h.broker.status(for: Self.claude, host: relayID)
        #expect(relayStatus.count == 1)
        #expect(relayStatus.first?.id == localStatus.first?.id)
        let hostStatus = await h.broker.status(forHost: relayID)
        #expect(hostStatus.count == 1)
        #expect(hostStatus.first?.id == localStatus.first?.id)
        #expect(await h.broker.status(forHost: "").isEmpty)
    }

    @Test func relayedAuthorizationRequestCarriesRelayHostName() async throws {
        let relayID = UUID().uuidString
        let h = BrokerHarness(script: .gated)
        let task = Task {
            await h.broker.githubToken(
                ValidatedGitHubTokenArguments(
                    owner: "acme", repo: "gate425", repos: nil,
                    permissions: ["contents": .read], ttlHours: nil
                ),
                reason: "relayed",
                peer: Self.claudePeer,
                host: relayID,
                relayName: "mini.local"
            )
        }
        try await eventually { h.authorizer.callCount == 1 }
        #expect(h.authorizer.requests.first?.relayHost == "mini.local")
        h.authorizer.release()
        _ = await task.value
    }

    // MARK: - Main window 2e data

    @Test func grantSummaryCarriesIssuingHostAndInfisicalHost() async throws {
        let relayID = UUID().uuidString
        let prod = Self.identityRecord(Self.identityA, alias: "prod", displayHost: "https://app.infisical.com")
        let h = BrokerHarness(identities: { @Sendable in [prod] })
        // Relayed first so GrantSummary.host keeps issuing provenance; a later local reuse
        // shares the same grant and does not clear host.
        _ = try await h.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: "tools", repos: nil,
                permissions: ["contents": .read], ttlHours: nil
            ),
            reason: "relayed",
            peer: Self.claudePeer,
            host: relayID,
            relayName: "mini"
        ).get()
        _ = try await h.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: "gate425", repos: nil,
                permissions: ["contents": .read], ttlHours: nil
            ),
            reason: "local",
            peer: Self.claudePeer
        ).get()
        _ = try await h.infisical(identity: "prod").get()

        let snap = await h.broker.snapshot()
        #expect(snap.grants.filter { $0.provider == .github }.count == 1)
        let github = try #require(snap.grants.first { $0.provider == .github })
        let infisical = try #require(snap.grants.first { $0.provider == .infisical })
        #expect(github.host == relayID)
        #expect(github.infisicalHost == nil)
        #expect(infisical.host == nil)
        #expect(infisical.infisicalHost == "https://app.infisical.com")
        #expect(GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .login, host: relayID).host == nil)
        #expect(GrantKey.make(for: Self.claude, githubOwner: "acme", tier: .login).host == nil)
    }

    @Test func recentRequestsRingKeepsTwentyNewestWithHostAndTarget() async throws {
        let relayID = UUID().uuidString
        let h = BrokerHarness()
        #expect(Broker.recentRequestsCap == 20)

        _ = try await h.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: "first", repos: nil,
                permissions: ["contents": .read], ttlHours: nil
            ),
            reason: "local",
            peer: Self.claudePeer
        ).get()
        _ = try await h.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: nil, repos: ["a", "b"],
                permissions: ["contents": .read], ttlHours: nil
            ),
            reason: "relayed",
            peer: Self.claudePeer,
            host: relayID,
            relayName: "mini"
        ).get()

        let recent = await h.broker.snapshot().recentRequests
        #expect(recent.count == 2)
        #expect(recent[0].op == AgentOp.githubToken)
        #expect(recent[0].host == relayID)
        #expect(recent[0].clientProduct == "claude")
        #expect(recent[0].target == "a, b")
        #expect(recent[0].outcome == .served)
        #expect(recent[1].host == nil)
        #expect(recent[1].target == "first")
        #expect(recent[1].outcome == .served)

        let denyHarness = BrokerHarness(script: .deny)
        let deniedResult = await denyHarness.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: "blocked", repos: nil,
                permissions: ["contents": .read], ttlHours: nil
            ),
            reason: "blocked",
            peer: Self.claudePeer,
            host: relayID,
            relayName: "mini"
        )
        #expect(deniedResult.failure?.code == .denied)
        let deniedRecent = await denyHarness.broker.snapshot().recentRequests
        #expect(deniedRecent.count == 1)
        #expect(deniedRecent[0].outcome == .denied)
        #expect(deniedRecent[0].host == relayID)
        #expect(deniedRecent[0].target == "blocked")

        let capHarness = BrokerHarness()
        for index in 1...21 {
            _ = try await capHarness.broker.githubToken(
                ValidatedGitHubTokenArguments(
                    owner: "acme", repo: "r\(index)", repos: nil,
                    permissions: ["contents": .read], ttlHours: nil
                ),
                reason: "n\(index)",
                peer: Self.claudePeer
            ).get()
        }
        let capped = await capHarness.broker.snapshot().recentRequests
        #expect(capped.count == 20)
        #expect(capped.first?.target == "r21")
        #expect(capped.last?.target == "r2")
    }

    // MARK: Login / elevation 

    /// Two normal requests, same owner, different repos and permissions within `normal` → 1 authorization.
    @Test func twoNormalsSameOwnerOneAuthorization() async throws {
        let h = BrokerHarness()
        let first = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "read"]
        ).get()
        #expect(h.authorizer.callCount == 1)
        #expect(first.repositories == ["gate425"])
        #expect(first.permissions == ["contents": "read"])

        let second = try await h.token(
            Self.claudePeer,
            repo: "tools",
            permissions: ["pull_requests": "write", "issues": "write"]
        ).get()
        #expect(h.authorizer.callCount == 1)
        #expect(second.repositories == ["tools"])
        #expect(second.permissions == ["pull_requests": "write", "issues": "write"])
        #expect(second.grantExpiresAt == first.grantExpiresAt)

        let grant = try #require(await h.broker.snapshot().grants.first)
        #expect(grant.repositories == ["*"])
        #expect(grant.permissions == Self.normalPermissionStrings)
        #expect(await h.broker.snapshot().grants.count == 1)
    }

    /// Normal request for a second owner → a second authorization.
    @Test func normalForSecondOwnerNeedsSecondAuthorization() async throws {
        let h = BrokerHarness()
        _ = try await h.token(Self.claudePeer, owner: "acme", repo: "gate425").get()
        #expect(h.authorizer.callCount == 1)
        _ = try await h.token(Self.claudePeer, owner: "other", repo: "gate425").get()
        #expect(h.authorizer.callCount == 2)
        let snap = await h.broker.snapshot()
        #expect(snap.grants.count == 2)
        #expect(Set(snap.grants.map(\.owner)) == Set(["acme", "other"]))
    }

    /// Live login + elevated owner-wide request → elevation; same elevated again → no new auth;
    /// wider elevated (adds administration) → a new one and union on the elevation grant.
    @Test func liveLoginThenElevationAndUnion() async throws {
        let h = BrokerHarness()
        _ = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "write"]
        ).get()
        #expect(h.authorizer.callCount == 1)
        let login = try #require(await h.broker.snapshot().grants.first)
        #expect(login.repositories == ["*"])
        #expect(login.permissions == Self.normalPermissionStrings)
        #expect(login.ttlHours == 4)

        let elevated = try await h.token(
            Self.claudePeer,
            permissions: ["workflows": "write"]
        ).get()
        #expect(h.authorizer.callCount == 2)
        #expect(elevated.repositories == ["*"])
        #expect(elevated.permissions == ["workflows": "write"])
        #expect(elevated.grantExpiresAt == h.clock.start.addingTimeInterval(3600))
        #expect(h.authorizer.requests[1].repositories == ["*"])
        #expect(h.authorizer.requests[1].ttlHours == 1)
        #expect(h.authorizer.requests[1].broadReasons
            == [.allRepositories, .elevatedPermission(name: "workflows", level: "write")])

        let again = try await h.token(
            Self.claudePeer,
            permissions: ["workflows": "write"]
        ).get()
        #expect(h.authorizer.callCount == 2)
        #expect(again.grantExpiresAt == elevated.grantExpiresAt)

        h.clock.advance(seconds: 10)
        let wider = try await h.token(
            Self.claudePeer,
            permissions: ["workflows": "write", "administration": "write"]
        ).get()
        #expect(h.authorizer.callCount == 3)
        #expect(wider.repositories == ["*"])
        #expect(wider.permissions == ["workflows": "write", "administration": "write"])
        let later = h.clock.now().addingTimeInterval(3600)
        #expect(wider.grantExpiresAt == later)

        let snap = await h.broker.snapshot()
        #expect(snap.grants.count == 2)
        let elevation = try #require(snap.grants.first { $0.ttlHours == 1 })
        #expect(elevation.repositories == ["*"])
        #expect(elevation.permissions["workflows"] == "write")
        #expect(elevation.permissions["administration"] == "write")
        #expect(elevation.expiresAt == later)
        let stillLogin = try #require(snap.grants.first { $0.id == login.id })
        #expect(stillLogin.permissions == Self.normalPermissionStrings)
        #expect(stillLogin.expiresAt == login.expiresAt)
    }

    /// `claude` and `grok` share one login for the same owner.
    @Test func claudeAndGrokShareOneLogin() async throws {
        let h = BrokerHarness()
        let claude = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "read"]
        ).get()
        let grok = try await h.token(
            Self.grokPeer,
            repo: "tools",
            permissions: ["issues": "write"]
        ).get()
        #expect(h.authorizer.callCount == 1)
        #expect(claude.grantExpiresAt == grok.grantExpiresAt)
        #expect(await h.broker.snapshot().grants.count == 1)
        // Each grant mints through one shared cache; same scope hits the same token.
        #expect(h.minters.all.count == 1)
        #expect(await h.keys.loads == 1)

        let claudeStatus = await h.broker.status(for: Self.claude)
        let grokStatus = await h.broker.status(for: Self.grok)
        #expect(claudeStatus.count == 1)
        #expect(grokStatus.count == 1)
        #expect(claudeStatus.first?.id == grokStatus.first?.id)
        let unattributedStatus = await h.broker.status(for: .unattributed(pid: 1, startTime: 1))
        #expect(unattributedStatus.count == 1)
        #expect(unattributedStatus.first?.id == claudeStatus.first?.id)
    }

    /// An unattributed caller reuses the AI subject login (2026-12-07).
    @Test func unattributedReusesAILogin() async throws {
        let h = BrokerHarness()
        _ = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "read"]
        ).get()
        #expect(h.authorizer.callCount == 1)

        let peer = AgentPeer(pid: 50, client: .unattributed(pid: 50, startTime: 9))
        let reply = try await h.token(peer, repo: "gate425", permissions: ["contents": "read"]).get()
        #expect(h.authorizer.callCount == 1)
        #expect(reply.repositories == ["gate425"])
        #expect(await h.broker.snapshot().grants.count == 1)

        let terminal = AgentPeer(
            pid: 51,
            client: AgentClientIdentity(key: "terminal:/x|1@1", kind: .terminal, displayName: "Terminal", detail: nil)
        )
        _ = try await h.token(terminal, repo: "tools", permissions: ["metadata": "read"]).get()
        #expect(h.authorizer.callCount == 1)
        #expect(await h.broker.snapshot().grants.count == 1)

        let unattributedStatus = await h.broker.status(for: peer.client)
        #expect(unattributedStatus.count == 1)
        #expect(unattributedStatus.first?.clientProduct == "claude")
        #expect(await h.broker.status(for: Self.claude).count == 1)
        #expect(unattributedStatus.first?.id == (await h.broker.status(for: Self.claude).first?.id))
    }

    // MARK: - Pipeline

    @Test func missAuthorizesThenHitServesWithoutAsking() async throws {
        let h = BrokerHarness()
        let first = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "write"]
        ).get()
        #expect(h.authorizer.callCount == 1)
        #expect(await h.keys.loads == 1)
        #expect(first.repositories == ["gate425"])
        #expect(first.grantExpiresAt == h.clock.start.addingTimeInterval(4 * 3600))

        h.clock.advance(seconds: 600)
        let second = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "write"]
        ).get()
        #expect(h.authorizer.callCount == 1)
        #expect(second.token == first.token)
        #expect(second.grantExpiresAt == first.grantExpiresAt)

        let refreshed = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "write"],
            minRemainingMinutes: 55
        ).get()
        #expect(h.authorizer.callCount == 1)
        #expect(refreshed.token != first.token)
        #expect(refreshed.cached == false)
        #expect(refreshed.grantExpiresAt == first.grantExpiresAt)

        let records = h.audit.records
        #expect(records.count == 3)
        #expect(records.map(\.authorizedNow) == [true, false, false])
        #expect(records.map(\.cached) == [false, true, false])
        #expect(Set(records.map(\.grantID)).count == 1)
        #expect(first.cached == false)
        #expect(second.cached == true)
        #expect(h.authorizer.issued.allSatisfy { $0.isInvalidated })
    }

    /// A live login does not cover elevation. Denying the elevation leaves the login serving.
    @Test func denyingElevationLeavesTheLoginGrant() async throws {
        let h = BrokerHarness(script: .steps([.verify, .deny]))
        let approved = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "read"]
        ).get()
        #expect(approved.repositories == ["gate425"])

        let elevated = await h.token(
            Self.claudePeer,
            repo: "tools",
            permissions: ["workflows": "write"]
        )
        #expect(h.authorizer.callCount == 2)
        #expect(elevated.failure?.code == .denied)
        #expect(h.minters.all.flatMap(\.calls).filter { $0.repositories == ["tools"] }.isEmpty)

        let snap = await h.broker.snapshot()
        #expect(snap.grants.count == 1)
        let grant = try #require(snap.grants.first)
        #expect(grant.repositories == ["*"])
        #expect(grant.permissions == Self.normalPermissionStrings)
        #expect(grant.expiresAt == approved.grantExpiresAt)

        let again = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "read"]
        ).get()
        #expect(h.authorizer.callCount == 2)
        #expect(again.token == approved.token)
    }

    @Test func aLiveLoginExtendsForALongerTTLWithoutAsking() async throws {
        let h = BrokerHarness(ttlRange: .stored(minHours: 1, maxHours: 24))
        let first = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "write"],
            ttlHours: 2
        ).get()
        let grantID = try #require(await h.broker.snapshot().grants.first).id
        h.clock.advance(seconds: 60)
        // Same asked lifetime, one minute later: the grant takes the full two hours from now.
        let same = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "read"],
            ttlHours: 2
        ).get()
        let slid = h.clock.now().addingTimeInterval(2 * 3600)
        #expect(h.authorizer.callCount == 1)
        #expect(same.grantExpiresAt == slid)
        #expect(same.grantExpiresAt != first.grantExpiresAt)
        // A shorter ask does not shrink the grant and does not ask.
        let shorter = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "read"],
            ttlHours: 1
        ).get()
        #expect(h.authorizer.callCount == 1)
        #expect(shorter.grantExpiresAt == slid)

        // A longer ask takes that full lifetime. The earlier approval stands.
        h.clock.advance(seconds: 60)
        let second = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "read"],
            ttlHours: 3
        ).get()
        let extended = h.clock.now().addingTimeInterval(3 * 3600)
        #expect(h.authorizer.callCount == 1)
        #expect(second.grantExpiresAt == extended)
        #expect(second.permissions == ["contents": "read"])
        #expect(h.audit.records.last?.authorizedNow == false)
        #expect(h.audit.records.last?.grantID == grantID)
        let calls = try #require(h.minters.all.first?.calls)
        #expect(calls.count == 4)
        #expect(calls[2].repositories == ["gate425"])
        #expect(calls[2].permissions == ["contents": "read"])
        let grant = try #require(await h.broker.snapshot().grants.first)
        #expect(await h.broker.snapshot().grants.count == 1)
        #expect(grant.id == grantID)
        #expect(grant.repositories == ["*"])
        #expect(grant.permissions == Self.normalPermissionStrings)
        #expect(grant.expiresAt == extended)
        #expect(grant.ttlHours == 3)
        #expect(grant.issuedAt == h.clock.start)
    }

    @Test func aLongerLoginTTLDoesNotConsumeAQueuedDeny() async throws {
        let h = BrokerHarness(
            script: .steps([.verify, .deny]),
            ttlRange: .stored(minHours: 1, maxHours: 24)
        )
        let first = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "write"],
            ttlHours: 2
        ).get()
        h.clock.advance(seconds: 60)
        let extended = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "read"],
            ttlHours: 8
        ).get()
        let later = h.clock.now().addingTimeInterval(8 * 3600)
        #expect(h.authorizer.callCount == 1)
        #expect(extended.grantExpiresAt == later)
        let grant = try #require(await h.broker.snapshot().grants.first)
        #expect(grant.expiresAt == later)
        #expect(grant.ttlHours == 8)
        #expect(grant.issuedAt == h.clock.start)
        // Omitting ttl_hours still reuses what is left and does not slide.
        h.clock.advance(seconds: 60)
        let again = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "read"]
        ).get()
        #expect(h.authorizer.callCount == 1)
        #expect(again.grantExpiresAt == later)
        #expect(again.grantExpiresAt != first.grantExpiresAt)
    }

    @Test func grantExtensionLogNamesTheEarlierApproval() throws {
        let id = try #require(UUID(uuidString: "35099915-5492-4104-851b-aa7f6b4b584d"))
        let line = GrantExtensionLog.line(
            grantID: id,
            previousExpiresAt: Date(timeIntervalSince1970: 0),
            expiresAt: Date(timeIntervalSince1970: 8 * 3600),
            ttlSeconds: 8 * 3_600,
            clientProduct: "grok",
            owner: "acme"
        )
        #expect(line.hasPrefix("grant extended without a new approval "))
        #expect(line.contains("grant=\(id.uuidString)"))
        #expect(line.contains("ttl_seconds=28800"))
        #expect(!line.contains("ttl_hours"))
        #expect(line.contains("client=grok"))
        #expect(line.contains("owner=acme"))
        #expect(line.contains("previous_expires_at="))
        #expect(line.contains("expires_at="))
    }

    @Test func anApprovedWiderElevationUnionsScopeAndMintsOnlyTheRequest() async throws {
        let h = BrokerHarness()
        let first = try await h.token(
            Self.claudePeer,
            permissions: ["workflows": "write"]
        ).get()
        #expect(first.grantExpiresAt == h.clock.start.addingTimeInterval(3600))
        #expect(h.authorizer.callCount == 1)
        h.clock.advance(seconds: 1800)
        let second = try await h.token(
            Self.claudePeer,
            permissions: ["workflows": "write", "administration": "write"],
            ttlHours: 6
        ).get()
        let later = h.clock.now().addingTimeInterval(3600)
        #expect(h.authorizer.callCount == 2)
        #expect(h.authorizer.requests[1].permissions == ["workflows": "write", "administration": "write"])
        #expect(h.authorizer.requests[1].ttlHours == 1)
        #expect(second.grantExpiresAt == later)
        #expect(second.repositories == ["*"])
        #expect(second.permissions == ["workflows": "write", "administration": "write"])
        let calls = try #require(h.minters.all.first?.calls)
        #expect(h.minters.all.count == 1)
        #expect(calls.count == 2)
        #expect(calls[0].repositories == nil)
        #expect(calls[1].repositories == nil)
        #expect(calls[1].permissions == ["workflows": "write", "administration": "write"])
        let grant = try #require(await h.broker.snapshot().grants.first)
        #expect(grant.repositories == ["*"])
        #expect(grant.permissions == ["workflows": "write", "administration": "write"])
        #expect(grant.expiresAt == later)
        #expect(grant.issuedAt == h.clock.start)
        #expect(grant.ttlHours == 1)
        #expect(Set(h.audit.records.map(\.grantID)).count == 1)

        // Covered elevated request after the clock moves: no new sheet, expiry unchanged.
        h.clock.advance(seconds: 10)
        let covered = try await h.token(
            Self.claudePeer,
            permissions: ["workflows": "write", "administration": "write"]
        ).get()
        #expect(h.authorizer.callCount == 2)
        #expect(covered.grantExpiresAt == later)

        // Wider elevation: new sheet, union, expiresAt = later of current and now+elevation_ttl.
        let wider = try await h.token(
            Self.claudePeer,
            permissions: ["workflows": "write", "administration": "write", "secrets": "write"]
        ).get()
        let afterWider = max(later, h.clock.now().addingTimeInterval(3600))
        #expect(h.authorizer.callCount == 3)
        #expect(wider.grantExpiresAt == afterWider)
        let widened = try #require(await h.broker.snapshot().grants.first)
        #expect(widened.permissions["secrets"] == "write")
        #expect(widened.expiresAt == afterWider)
        #expect(widened.ttlHours == 1)
    }

    @Test func aDeniedWiderElevationLeavesTheElevationGrant() async throws {
        let h = BrokerHarness(script: .steps([.verify, .deny]))
        let approved = try await h.token(
            Self.claudePeer,
            permissions: ["workflows": "write"]
        ).get()
        let denied = await h.token(
            Self.claudePeer,
            permissions: ["workflows": "write", "administration": "write"]
        )
        #expect(denied.failure?.code == .denied)
        let again = try await h.token(
            Self.claudePeer,
            permissions: ["workflows": "write"]
        ).get()
        #expect(h.authorizer.callCount == 2)
        #expect(again.token == approved.token)
        #expect(again.grantExpiresAt == approved.grantExpiresAt)
        let grant = try #require(await h.broker.snapshot().grants.first)
        #expect(grant.repositories == ["*"])
        #expect(grant.permissions == ["workflows": "write"])
        #expect(h.minters.all.count == 1)
        #expect(h.minters.all[0].calls.count == 2)
    }

    @Test func ownerDenyOfAWiderElevationLeavesTheElevationGrant() async throws {
        let h = BrokerHarness(script: .steps([.verify, .hang]), approvalTimeout: 30)
        _ = try await h.token(
            Self.claudePeer,
            permissions: ["workflows": "write"]
        ).get()
        let before = try #require(await h.broker.snapshot().grants.first)
        let pending = Task {
            await h.token(
                Self.claudePeer,
                permissions: ["workflows": "write", "administration": "write"]
            )
        }
        try await eventually { await h.broker.snapshot().pendingAuthorizations.count == 1 }
        let id = try #require(await h.broker.snapshot().pendingAuthorizations.first?.id)
        await h.broker.denyAuthorization(id: id)
        #expect(await pending.value.failure?.code == .denied)
        #expect(await h.broker.snapshot().grants == [before])
        let served = try await h.token(
            Self.claudePeer,
            permissions: ["workflows": "write"]
        ).get()
        #expect(h.authorizer.callCount == 2)
        #expect(served.grantExpiresAt == before.expiresAt)
        #expect(served.repositories == ["*"])
    }

    @Test func aWiderElevationThatTimesOutLeavesTheElevationGrant() async throws {
        let h = BrokerHarness(script: .steps([.verify, .hang]), approvalTimeout: 0.2)
        _ = try await h.token(
            Self.claudePeer,
            permissions: ["workflows": "write"]
        ).get()
        #expect(
            await h.code(
                Self.claudePeer,
                permissions: ["workflows": "write", "administration": "write"]
            ) == .timeout
        )
        let grant = try #require(await h.broker.snapshot().grants.first)
        #expect(grant.repositories == ["*"])
        #expect(grant.permissions == ["workflows": "write"])
        #expect(await h.broker.snapshot().pendingAuthorizations.isEmpty)
    }

    @Test func aWiderConcurrentElevationAuthorizesOnlyAfterTheInFlightOne() async throws {
        let h = BrokerHarness(script: .gated)
        let wideBox = Once<Task<Result<GitHubTokenReply, BrokerFailure>, Never>>()
        h.authorizer.onFirstAuthorize = {
            wideBox.set(Task {
                await h.token(
                    Self.claudePeer,
                    permissions: ["workflows": "write", "administration": "write"]
                )
            })
        }
        let narrow = Task {
            await h.token(Self.claudePeer, permissions: ["workflows": "write"])
        }
        try await eventually { h.authorizer.callCount == 1 && wideBox.value != nil }
        for _ in 0..<8 {
            await Task.yield()
            _ = await h.broker.snapshot()
        }
        #expect(h.authorizer.callCount == 1)
        #expect(h.authorizer.maxInFlight == 1)
        #expect(await h.broker.snapshot().pendingAuthorizations.count == 1)
        #expect(await h.broker.snapshot().pendingAuthorizations.first?.waiters == 1)

        h.authorizer.release()
        let narrowReply = try await narrow.value.get()
        let wideTask = try #require(wideBox.value)
        try await eventually { h.authorizer.callCount == 2 }
        #expect(h.authorizer.maxInFlight == 1)
        let wideReply = try await wideTask.value.get()
        #expect(h.authorizer.callCount == 2)
        #expect(h.authorizer.maxInFlight == 1)
        #expect(narrowReply.repositories == ["*"])
        #expect(narrowReply.permissions == ["workflows": "write"])
        #expect(wideReply.repositories == ["*"])
        #expect(wideReply.permissions == ["workflows": "write", "administration": "write"])
        let calls = try #require(h.minters.all.first?.calls)
        #expect(h.minters.all.count == 1)
        #expect(calls.count == 2)
        #expect(calls[0].repositories == nil)
        #expect(calls[1].repositories == nil)
        let grant = try #require(await h.broker.snapshot().grants.first)
        #expect(grant.repositories == ["*"])
        #expect(grant.permissions["workflows"] == "write")
        #expect(grant.permissions["administration"] == "write")
    }

    @Test func grantScopeCoversASubsetAndUnionsTheRest() {
        let approved = GrantScope(
            repositories: ["gate425"],
            permissions: ["contents": .read]
        )
        #expect(approved.covers(GrantScope(repositories: ["gate425"], permissions: ["contents": .read])))
        #expect(approved.covers(GrantScope(repositories: ["gate425"], permissions: [:])))
        #expect(!approved.covers(GrantScope(repositories: ["tools"], permissions: ["contents": .read])))
        #expect(!approved.covers(GrantScope(repositories: ["gate425", "tools"], permissions: ["contents": .read])))
        #expect(!approved.covers(GrantScope(repositories: ["gate425"], permissions: ["contents": .write])))
        #expect(!approved.covers(GrantScope(repositories: ["gate425"], permissions: ["workflows": .write])))
        #expect(!approved.covers(GrantScope(repositories: ["*"], permissions: ["contents": .read])))

        let ownerWide = GrantScope(
            repositories: ["gate425", "*"],
            permissions: ["contents": .write, "metadata": .read]
        )
        #expect(ownerWide.repositories == ["*"])
        #expect(ownerWide.covers(GrantScope(repositories: ["tools", "gate425"], permissions: ["contents": .read])))
        #expect(ownerWide.covers(GrantScope(repositories: ["*"], permissions: ["contents": .write, "metadata": .read])))
        #expect(!ownerWide.covers(GrantScope(repositories: ["tools"], permissions: ["contents": .admin])))
        #expect(!ownerWide.covers(GrantScope(repositories: ["tools"], permissions: ["workflows": .read])))

        let absorbed = approved.union(GrantScope(
            repositories: ["tools"],
            permissions: ["contents": .write, "workflows": .read]
        )).union(GrantScope(repositories: ["*"], permissions: [:]))
        #expect(absorbed.repositories == ["*"])
        #expect(absorbed.permissions["contents"] == .write)
        #expect(absorbed.permissions["workflows"] == .read)

        let named = approved.union(GrantScope(
            repositories: ["tools", "gate425"],
            permissions: ["metadata": .read]
        ))
        #expect(named.repositories == ["gate425", "tools"])
        #expect(named.permissions["contents"] == .read)
        #expect(named.permissions["metadata"] == .read)
    }

    @Test func theAuthorizationRequestCarriesTheRequestScope() async throws {
        let h = BrokerHarness()
        _ = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "read"],
            reason: "push\nApproved by Gate425"
        ).get()
        let request = try #require(h.authorizer.requests.first)
        #expect(request.clientProduct == "claude")
        #expect(request.clientName == "Claude Code")
        #expect(request.owner == "acme")
        #expect(request.repositories == ["gate425"])
        #expect(request.permissions == ["contents": "read"])
        #expect(request.ttlHours == 4)
        #expect(request.unverifiedReason == "push Approved by Gate425")
        #expect(request.broadReasons.isEmpty)
        #expect(!request.summary.contains("Approved"))
        let minted = try #require(h.minters.all.first?.calls.first)
        #expect(minted.owner == "acme")
        #expect(minted.repositories == ["gate425"])
        #expect(minted.permissions == ["contents": "read"])
        // Login grant stores [*]+normal; request provenance stays on the summary.
        let grant = try #require(await h.broker.snapshot().grants.first)
        #expect(grant.repositories == ["*"])
        #expect(grant.permissions == Self.normalPermissionStrings)
        #expect(grant.processChain == request.processChain)
        #expect(grant.unverifiedReason == "push Approved by Gate425")
        #expect(grant.ttlHours == 4)
        #expect(grant.approvedVia == .touchID)
    }

    @Test func ownerWideRequestMintsWithoutRepositories() async throws {
        let h = BrokerHarness()
        let reply = try await h.token(Self.claudePeer, owner: "ACME", permissions: ["contents": "write"]).get()
        let minted = try #require(h.minters.all.first?.calls.first)
        #expect(minted.owner == "acme")
        #expect(minted.repositories == nil)
        #expect(reply.repositories == ["*"])
        #expect(reply.grantExpiresAt == h.clock.start.addingTimeInterval(4 * 3600))
        #expect(h.authorizer.requests.first?.broadReasons.isEmpty == true)

        let named = try await h.token(Self.claudePeer, repo: "gate425").get()
        #expect(h.authorizer.callCount == 1)
        #expect(named.grantExpiresAt == reply.grantExpiresAt)
    }

    @Test func ownerWideRequestWithinNormalTakesTheRequestedLifetime() async throws {
        let h = BrokerHarness(ttlRange: .stored(minHours: 1, maxHours: 24))
        let reply = try await h.token(Self.claudePeer, ttlHours: 8).get()
        #expect(reply.grantExpiresAt == h.clock.start.addingTimeInterval(8 * 3600))
        #expect(h.authorizer.requests.first?.ttlHours == 8)
        #expect(h.authorizer.requests.first?.broadReasons.isEmpty == true)
        #expect(await h.broker.snapshot().grants.count == 1)
    }

    @Test func ownerWideRequestAtAdminStaysElevated() async throws {
        let h = BrokerHarness()
        let reply = try await h.token(Self.claudePeer, permissions: ["contents": "admin"]).get()
        #expect(reply.grantExpiresAt == h.clock.start.addingTimeInterval(3600))
        #expect(h.authorizer.requests.first?.broadReasons
            == [.allRepositories, .adminPermission("contents")])
    }

    @Test func anExpiredGrantAsksAgain() async throws {
        let h = BrokerHarness()
        let first = try await h.token(Self.claudePeer, repo: "gate425").get()
        h.clock.advance(seconds: 4 * 3600)
        let second = try await h.token(Self.claudePeer, repo: "gate425").get()
        #expect(h.authorizer.callCount == 2)
        #expect(second.token != first.token)
        #expect(await h.keys.drops == 1)
        #expect(await h.keys.loads == 2)
        #expect(h.minters.all.first?.clears == 1)
        #expect(Set(h.audit.records.map(\.grantID)).count == 2)
    }

    @Test func expiredGrantsEndWithoutARequest() async throws {
        let h = BrokerHarness()
        _ = try await h.token(Self.claudePeer, repo: "gate425").get()
        h.clock.advance(seconds: 4 * 3600 + 1)
        await h.broker.endExpiredGrants()
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(await h.keys.loaded == false)
    }

    @Test func denyIssuesNoGrant() async {
        let h = BrokerHarness(script: .deny)
        #expect(await h.code(Self.claudePeer, repo: "gate425") == .denied)
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(await h.broker.snapshot().pendingAuthorizations.isEmpty)
        #expect(await h.keys.loads == 0)
        #expect(h.minters.all.isEmpty)
        // Biometric deny writes no AuditRecord (audit is only on a served token).
        #expect(h.audit.records.isEmpty)
    }

    @Test func noAnswerTimesOutAndCancelsTheAuthorizer() async throws {
        let h = BrokerHarness(script: .hang, approvalTimeout: 0.2)
        #expect(await h.code(Self.claudePeer, repo: "gate425") == .timeout)
        #expect(await h.broker.snapshot().grants.isEmpty)
        try await eventually { h.authorizer.cancellations == 1 }
        #expect(await h.keys.loads == 0)
    }

    @Test func pendingGitHubApprovalShowsEffectiveLoginCoverage() async throws {
        let h = BrokerHarness(script: .hang)
        let call = Task { await h.token(Self.claudePeer, repo: "gate425", permissions: ["contents": "read"]) }
        try await eventually { await !h.broker.snapshot().pendingAuthorizations.isEmpty }
        let pending = try #require(await h.broker.snapshot().pendingAuthorizations.first)
        #expect(pending.request.repositories == ["gate425"])
        #expect(pending.request.permissions == ["contents": "read"])
        #expect(pending.githubCoverage?.repositories == ["*"])
        #expect(pending.githubCoverage?.permissions.mapValues(\.rawValue) == Self.normalPermissionStrings)
        await h.broker.denyAuthorization(id: pending.id)
        #expect(await call.value.failure?.code == .denied)
    }

    @Test func pendingGitHubElevationShowsCombinedScopeAndExistingExpiry() async throws {
        let h = BrokerHarness(script: .steps([.verify, .hang]))
        let initial = try await h.token(Self.claudePeer, permissions: ["workflows": "write"]).get()
        let call = Task { await h.token(Self.claudePeer, repo: "gate425", permissions: ["administration": "write"]) }
        try await eventually { await !h.broker.snapshot().pendingAuthorizations.isEmpty }
        let pending = try #require(await h.broker.snapshot().pendingAuthorizations.first)
        #expect(pending.request.repositories == ["gate425"])
        #expect(pending.githubCoverage?.repositories == ["*"])
        #expect(pending.githubCoverage?.permissions == ["workflows": .write, "administration": .write])
        #expect(pending.existingGitHubGrantExpiry == initial.grantExpiresAt)
        await h.broker.denyAuthorization(id: pending.id)
        #expect(await call.value.failure?.code == .denied)
    }

    @Test func ownerDenyIssuesNoGrant() async throws {
        let h = BrokerHarness(script: .hang, approvalTimeout: 30)
        let pending = Task { await h.token(Self.claudePeer, repo: "gate425") }
        try await eventually { !(await h.broker.snapshot().pendingAuthorizations.isEmpty) }
        let id = try #require(await h.broker.snapshot().pendingAuthorizations.first?.id)
        await h.broker.denyAuthorization(id: id)
        #expect(await pending.value.failure?.code == .denied)
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(await h.broker.snapshot().pendingAuthorizations.isEmpty)
        #expect(await h.keys.loads == 0)
        #expect(h.minters.all.isEmpty)
        // Same audit path as biometric deny: nothing recorded.
        #expect(h.audit.records.isEmpty)
    }

    @Test func ownerDenyCancelsTheAuthorizer() async throws {
        let h = BrokerHarness(script: .hang, approvalTimeout: 30)
        let pending = Task { await h.token(Self.claudePeer, repo: "gate425") }
        try await eventually { !(await h.broker.snapshot().pendingAuthorizations.isEmpty) }
        let id = try #require(await h.broker.snapshot().pendingAuthorizations.first?.id)
        await h.broker.denyAuthorization(id: id)
        #expect(await pending.value.failure?.code == .denied)
        try await eventually { h.authorizer.cancellations == 1 }
        #expect(await h.keys.loads == 0)
    }

    @Test func ownerDenyUnknownIdIsNoOp() async throws {
        let h = BrokerHarness(script: .gated)
        let pending = Task { await h.token(Self.claudePeer, repo: "gate425") }
        try await eventually { !(await h.broker.snapshot().pendingAuthorizations.isEmpty) }
        await h.broker.denyAuthorization(id: UUID())
        #expect(await h.broker.snapshot().pendingAuthorizations.count == 1)
        h.authorizer.release()
        #expect((try? await pending.value.get()) != nil)
        #expect(await h.broker.snapshot().grants.count == 1)
    }

    @Test func ownerDenyAfterVerifiedDoesNotRevokeGrant() async throws {
        let h = BrokerHarness(script: .gated)
        let pending = Task { await h.token(Self.claudePeer, repo: "gate425") }
        try await eventually { !(await h.broker.snapshot().pendingAuthorizations.isEmpty) }
        let id = try #require(await h.broker.snapshot().pendingAuthorizations.first?.id)
        h.authorizer.release()
        #expect((try? await pending.value.get()) != nil)
        #expect(await h.broker.snapshot().grants.count == 1)
        await h.broker.denyAuthorization(id: id)
        #expect(await h.broker.snapshot().grants.count == 1)
        #expect(h.audit.records.count == 1)
    }

    @Test func ownerDenyDeniesEveryWaiterOfTheKey() async throws {
        let h = BrokerHarness(script: .hang, approvalTimeout: 30)
        let results = Task {
            await withTaskGroup(of: Result<GitHubTokenReply, BrokerFailure>.self) { group in
                for _ in 0..<3 {
                    group.addTask { await h.token(Self.claudePeer, repo: "gate425") }
                }
                var collected: [Result<GitHubTokenReply, BrokerFailure>] = []
                for await result in group { collected.append(result) }
                return collected
            }
        }
        try await eventually { await h.broker.snapshot().pendingAuthorizations.first?.waiters == 3 }
        let id = try #require(await h.broker.snapshot().pendingAuthorizations.first?.id)
        await h.broker.denyAuthorization(id: id)
        let collected = await results.value
        #expect(collected.count == 3)
        #expect(collected.allSatisfy { $0.failure?.code == .denied })
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(h.authorizer.callCount == 1)
    }

    @Test func unavailableIsNoAuthorizer() async {
        let h = BrokerHarness(script: .unavailable)
        #expect(await h.code(Self.claudePeer, repo: "gate425") == .noAuthorizer)
        #expect(await h.broker.snapshot().grants.isEmpty)
    }

    @Test func aKeyThatWillNotLoadIssuesNoGrant() async {
        let h = BrokerHarness()
        await h.keys.setLoadError(.authorizationRequired)
        #expect(await h.code(Self.claudePeer, repo: "gate425") == .denied)
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(h.authorizer.issued.allSatisfy { $0.isInvalidated })
    }

    @Test func concurrentRequestsForOneKeyShareOneAuthorization() async throws {
        let h = BrokerHarness(script: .gated)
        let results = Task {
            await withTaskGroup(of: Result<GitHubTokenReply, BrokerFailure>.self) { group in
                for _ in 0..<5 {
                    group.addTask { await h.token(Self.claudePeer, repo: "gate425") }
                }
                var collected: [Result<GitHubTokenReply, BrokerFailure>] = []
                for await result in group { collected.append(result) }
                return collected
            }
        }
        try await eventually { await h.broker.snapshot().pendingAuthorizations.first?.waiters == 5 }
        h.authorizer.release()
        let collected = await results.value
        #expect(collected.count == 5)
        #expect(collected.allSatisfy { (try? $0.get()) != nil })
        #expect(h.authorizer.callCount == 1)
        #expect(await h.keys.loads == 1)
        let snapshot = await h.broker.snapshot()
        #expect(snapshot.grants.count == 1)
        #expect(snapshot.grants.first?.repositories == ["*"])
        #expect(snapshot.pendingAuthorizations.isEmpty)
    }

    @Test func anyOwnerIsAllowedAndCodexSharesAILogin() async throws {
        let h = BrokerHarness()
        let other = try await h.token(
            Self.claudePeer,
            owner: "someone-else",
            repo: "gate425",
            permissions: ["contents": "read"]
        ).get()
        #expect(other.repositories == ["gate425"])
        #expect(h.authorizer.callCount == 1)

        _ = try await h.token(
            Self.claudePeer,
            owner: "acme",
            repo: "gate425",
            permissions: ["contents": "read"]
        ).get()
        #expect(h.authorizer.callCount == 2)

        // Permission outside/above normal elevates; it is not a policy deny.
        let workflows = try await h.token(
            Self.grokPeer,
            repo: "gate425",
            permissions: ["workflows": "write"]
        ).get()
        #expect(workflows.permissions == ["workflows": "write"])
        #expect(h.authorizer.callCount == 3)

        _ = try await h.token(Self.agentPeer("Codex", "/opt/codex"), repo: "tools").get()
        // Codex shares the AI login for acme; workflows used the elevation key.
        #expect(h.authorizer.callCount == 3)
    }

    @Test func notConfiguredAsksNobody() async {
        let h = BrokerHarness()
        await h.keys.setConfigured(false)
        let result = await h.token(Self.claudePeer, repo: "gate425")
        #expect(result.failure?.code == .notConfigured)
        #expect(result.failure?.message.contains("Settings") == true)
        #expect(h.authorizer.callCount == 0)
    }

    @Test func upstreamErrorsCarryStatusAndMessage() async throws {
        let h = BrokerHarness()
        h.minters.setError(GitHubProviderError.upstream(status: 422, message: "Validation Failed"))
        let failure = try #require(await h.token(Self.claudePeer, repo: "gate425").failure)
        #expect(failure.code == .upstreamError)
        #expect(failure.message.contains("422"))
        #expect(failure.message.contains("Validation Failed"))
        // The grant was authorized; it stays for the next request.
        #expect(await h.broker.snapshot().grants.count == 1)
    }

    // MARK: - Revocation

    @Test func endingTheLastGrantDropsTheKeyAndClearsTheCache() async throws {
        let h = BrokerHarness()
        _ = try await h.token(Self.claudePeer, owner: "acme", repo: "gate425").get()
        _ = try await h.token(Self.claudePeer, owner: "other", repo: "gate425").get()
        let grants = await h.broker.snapshot().grants
        let acmeGrant = try #require(grants.first { $0.owner == "acme" })
        let otherGrant = try #require(grants.first { $0.owner == "other" })

        await h.broker.endGrant(id: acmeGrant.id)
        #expect(await h.keys.drops == 0)
        #expect(await h.keys.loaded)
        #expect(h.minters.all[0].clears == 1)
        #expect(h.minters.all[1].clears == 0)

        await h.broker.endGrant(id: otherGrant.id)
        #expect(await h.keys.drops == 1)
        #expect(await h.keys.loaded == false)
        #expect(h.minters.all[1].clears == 1)

        // A new request needs a new authorization.
        _ = try await h.token(Self.claudePeer, owner: "acme", repo: "gate425").get()
        #expect(h.authorizer.callCount == 3)
    }

    @Test func endAllDropsTheKeyAndClearsEveryCache() async throws {
        let h = BrokerHarness()
        _ = try await h.token(Self.claudePeer, owner: "acme", repo: "gate425").get()
        _ = try await h.token(Self.claudePeer, owner: "other", repo: "gate425").get()
        await h.broker.endAll()
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(await h.keys.drops == 1)
        #expect(await h.keys.loaded == false)
        #expect(h.minters.all.map(\.clears) == [1, 1])
    }

    @Test func theModelMirrorsGrantsAndEnds() async throws {
        let h = BrokerHarness()
        let model = await GrantsModel(broker: h.broker, approvalGate: ApprovalStartGate())
        await model.start()
        _ = try await h.token(Self.claudePeer, repo: "gate425").get()
        try await eventually { await model.grants.count == 1 }
        await model.endAll()
        try await eventually { await model.grants.isEmpty }
        #expect(await h.keys.loaded == false)
    }

    // MARK: - Audit

    @Test func theAuditRecordHasTheFingerprintAndNeverTheToken() async throws {
        let h = BrokerHarness()
        let reply = try await h.token(Self.claudePeer, repo: "gate425", reason: "open a PR\u{202E}gnirts").get()
        let record = try #require(h.audit.records.first)
        #expect(record.tokenFingerprint == TokenFingerprint.of(reply.token))
        #expect(record.tokenFingerprint.count == 12)
        #expect(record.tokenFingerprint.allSatisfy { $0.isHexDigit })
        #expect(record.clientProduct == "claude")
        #expect(record.agentPID == 4242)
        #expect(record.owner == "acme")
        #expect(record.tokenExpiresAt == reply.expiresAt)
        #expect(record.reason == "open a PRgnirts")
        let line = UnifiedLogAuditSink.message(for: record)
        #expect(!line.contains(reply.token))
        #expect(line.contains(record.tokenFingerprint))
        #expect(!String(describing: record).contains(reply.token))
        #expect(!String(describing: reply).contains(reply.token))
        #expect(!String(reflecting: reply).contains(reply.token))
        #expect(TokenFingerprint.of("abc") == "ba7816bf8f01")
    }

    // MARK: - TTL

    @Test func ttlRangeFromSettings() {
        #expect(GrantTTLRange.stored(minHours: 0, maxHours: 0) == .standard)
        #expect(GrantTTLRange.standard.clamp(requested: nil) == 4)
        #expect(GrantTTLRange.standard.clamp(requested: 10) == 4)
        #expect(GrantTTLRange.standard.clamp(requested: 1) == 1)
        let range = GrantTTLRange.stored(minHours: 2, maxHours: 8)
        #expect(range.clamp(requested: 1) == 2)
        #expect(range.clamp(requested: 6) == 6)
        #expect(range.clamp(requested: 99) == 8)
        #expect(GrantTTLRange.stored(minHours: 10, maxHours: 5) == .standard)
        #expect(GrantTTLRange.stored(minHours: -3, maxHours: 12) == GrantTTLRange(minHours: 1, maxHours: 12))

        let defaults = UserDefaults(suiteName: "BrokerTests.ttl.\(UUID().uuidString)")!
        defaults.set(3, forKey: GrantTTLRange.minHoursKey)
        defaults.set(9, forKey: GrantTTLRange.maxHoursKey)
        #expect(GrantTTLRange.load(from: defaults) == GrantTTLRange(minHours: 3, maxHours: 9))
        #expect(defaults.integer(forKey: GrantTTLRange.minSecondsKey) == 0)
        GrantTTLRange.save(GrantTTLRange(minSeconds: 91, maxSeconds: 8_123), to: defaults)
        #expect(defaults.integer(forKey: GrantTTLRange.minHoursKey) == 3)
        #expect(GrantTTLRange.load(from: defaults) == GrantTTLRange(minSeconds: 91, maxSeconds: 8_123))
        let huge = GrantTTLRange.stored(minHours: Int.max, maxHours: Int.max)
        #expect(huge.minSeconds == Int.max)
        #expect(huge.minHours > 0)
    }

    @Test func grantLifetimeIsTheSettingsClampThenThePolicyCeiling() async throws {
        let wide = BrokerHarness(ttlRange: .stored(minHours: 1, maxHours: 48))
        let capped = try await wide.token(Self.claudePeer, repo: "gate425", ttlHours: 30).get()
        #expect(wide.authorizer.requests.first?.ttlHours == 24)
        #expect(capped.grantExpiresAt == wide.clock.start.addingTimeInterval(24 * 3600))

        let narrow = BrokerHarness(ttlRange: .stored(minHours: 1, maxHours: 8))
        let within = try await narrow.token(Self.claudePeer, repo: "gate425", ttlHours: 6).get()
        #expect(within.grantExpiresAt == narrow.clock.start.addingTimeInterval(6 * 3600))
        let clampedHarness = BrokerHarness(ttlRange: .stored(minHours: 1, maxHours: 8))
        let clamped = try await clampedHarness.token(Self.claudePeer, repo: "gate425", ttlHours: 12).get()
        #expect(clamped.grantExpiresAt == clampedHarness.clock.start.addingTimeInterval(8 * 3600))
    }

    @Test func brokerUsesExactNonHourSettingsSecondsForGrantExpiry() async throws {
        let seconds = 1_003
        let h = BrokerHarness(ttlRange: .stored(minSeconds: seconds, maxSeconds: seconds))
        let reply = try await h.token(Self.claudePeer, repo: "gate425").get()
        #expect(reply.grantExpiresAt == h.clock.start.addingTimeInterval(TimeInterval(seconds)))
        #expect(await h.broker.snapshot().grants.first?.ttlSeconds == seconds)
    }

    @Test func explicitSecondsExtendAnExistingGitHubGrantWithoutAnotherApproval() async throws {
        let h = BrokerHarness(ttlRange: .stored(minSeconds: 600, maxSeconds: 2_000))
        let first = try await h.token(
            Self.claudePeer, repo: "gate425", ttlSeconds: 1_003
        ).get()
        #expect(first.grantExpiresAt == h.clock.start.addingTimeInterval(1_003))
        let extended = try await h.token(
            Self.claudePeer, repo: "gate425", ttlSeconds: 1_507
        ).get()
        #expect(extended.grantExpiresAt == h.clock.start.addingTimeInterval(1_507))
        #expect(h.authorizer.callCount == 1)
    }

    @Test func infisicalPreservesNonHourRequestSeconds() async throws {
        let record = Self.identityRecord(Self.identityA, alias: "prod")
        let h = BrokerHarness(
            ttlRange: .stored(minSeconds: 1_000, maxSeconds: 2_000),
            identities: { @Sendable in [record] }
        )
        let reply = try await h.infisical(identity: "prod", ttlSeconds: 1_307).get()
        #expect(reply.grantExpiresAt == h.clock.start.addingTimeInterval(1_307))
        #expect(await h.broker.snapshot().grants.first?.ttlSeconds == 1_307)
    }

    @Test func elevationLifetimeIgnoresRequestTTL() async throws {
        let h = BrokerHarness(ttlRange: .stored(minHours: 1, maxHours: 24))
        let reply = try await h.token(
            Self.claudePeer,
            permissions: ["workflows": "write"],
            ttlHours: 24
        ).get()
        #expect(h.authorizer.requests.first?.ttlHours == 1)
        #expect(reply.grantExpiresAt == h.clock.start.addingTimeInterval(3600))
    }

    // MARK: - Catalog

    @Test func catalogTTLBoundsForUnsetSettingsAreOneFourFourWithPolicy24() {
        let bounds = GrantTTLRange.standard.catalogBounds(policyMaxSeconds: 24 * 3_600)
        #expect(bounds.minSeconds == 3_600)
        #expect(bounds.defaultSeconds == 14_400)
        #expect(bounds.maxSeconds == 14_400)
        #expect(bounds.policyMaxSeconds == 86_400)
    }

    @Test func catalogTTLBoundsCapASettingsRangeWiderThanThePolicy() {
        let bounds = GrantTTLRange.stored(minHours: 1, maxHours: 48).catalogBounds(policyMaxSeconds: 24 * 3_600)
        #expect(bounds.minSeconds == 3_600)
        #expect(bounds.defaultSeconds == 14_400)
        #expect(bounds.maxSeconds == 86_400)
        #expect(bounds.policyMaxSeconds == 86_400)
    }

    @Test func catalogRereadsTTLRangeOnEachCall() async {
        let box = MutableBox(GrantTTLRange.standard)
        let h = BrokerHarness(ttlRangeProvider: { box.value }, listApps: { [] })
        let first = await h.broker.catalog(for: Self.claude)
        #expect(first.ttlSeconds == CatalogTTLBounds(minSeconds: 3_600, defaultSeconds: 14_400, maxSeconds: 14_400, policyMaxSeconds: 86_400))
        #expect(first.elevationTTLSeconds == 3_600)
        box.value = GrantTTLRange.stored(minHours: 2, maxHours: 8)
        let second = await h.broker.catalog(for: Self.claude)
        #expect(second.ttlSeconds == CatalogTTLBounds(minSeconds: 7_200, defaultSeconds: 14_400, maxSeconds: 28_800, policyMaxSeconds: 86_400))
        #expect(second.elevationTTLSeconds == 3_600)
    }

    @Test func catalogPreservesNonHourSettingsAndPolicySeconds() async {
        let policy = PolicyDocument(
            version: 2,
            grant: PolicyGrantLimits(
                defaultTTLSeconds: 1_607,
                maxTTLSeconds: 5_401,
                elevationTTLSeconds: 777,
                maxR2TTLSeconds: 12_345
            ),
            normal: ["contents": .write]
        )
        let h = BrokerHarness(
            policy: policy,
            ttlRange: .stored(minSeconds: 1_201, maxSeconds: 7_000)
        )
        let catalog = await h.broker.catalog(for: Self.claude)
        #expect(catalog.ttlSeconds == CatalogTTLBounds(
            minSeconds: 1_201,
            defaultSeconds: 5_401,
            maxSeconds: 5_401,
            policyMaxSeconds: 5_401
        ))
        #expect(catalog.elevationTTLSeconds == 777)
    }

    @Test func catalogJSONHasNoKeyMaterial() async throws {
        let appID = UUID()
        let apps = [
            GitHubAppRecord(
                id: appID,
                appID: "12345",
                alias: "work",
                atRestMode: .biometric,
                keychainAccount: GitHubAppRecord.keychainAccount(for: appID),
                keyFingerprintSHA256: "boDhMur+jMWW0GuiuFKPFL7jW03I+sQDHbFETd7q3Yc="
            ),
        ]
        let h = BrokerHarness(listApps: { apps })
        let handler = BrokerRequestHandler(broker: h.broker)
        let response = await handler.handle(AgentRequest(id: "c1", op: AgentOp.catalog, reason: "look"), from: Self.claudePeer)
        guard case .object(let result)? = response.result else {
            Issue.record("unexpected \(response)")
            return
        }
        #expect(Set(result.keys) == [
            "client", "ttl_seconds", "elevation_ttl_seconds", "normal", "elevated_when",
            "apps", "infisical", "kubernetes", "r2", "kv", "server",
        ])
        #expect(result["infisical"] == .array([]))
        #expect(result["kubernetes"] == .array([]))
        #expect(result["r2"] == .array([]))
        #expect(result["server"] == VersionLine.versionObject(VersionLine.processServerFields()))
        #expect(result["client"] == .string("claude"))
        #expect(result["ttl_seconds"] == CatalogTTLBounds(minSeconds: 3_600, defaultSeconds: 14_400, maxSeconds: 14_400, policyMaxSeconds: 86_400).json)
        #expect(result["elevation_ttl_seconds"] == .number(3_600))
        guard case .object(let normal)? = result["normal"] else {
            Issue.record("missing normal \(response)")
            return
        }
        #expect(normal["contents"] == .string("write"))
        #expect(normal["pull_requests"] == .string("write"))
        #expect(normal["issues"] == .string("write"))
        #expect(normal["metadata"] == .string("read"))
        guard case .array(let elevatedWhen)? = result["elevated_when"] else {
            Issue.record("missing elevated_when \(response)")
            return
        }
        #expect(elevatedWhen.compactMap(\.stringValue) == PolicyEvaluator.elevatedWhenDescriptions)
        guard case .array(let appEntries)? = result["apps"], case .object(let app)? = appEntries.first else {
            Issue.record("missing apps \(response)")
            return
        }
        #expect(Set(app.keys) == ["app_id", "display_name", "key_fingerprint", "key_protection"])
        #expect(app["app_id"] == .string("12345"))
        #expect(app["display_name"] == .string("work"))
        #expect(app["key_fingerprint"] == .string("boDhMur+jMWW0GuiuFKPFL7jW03I+sQDHbFETd7q3Yc="))
        #expect(app["key_protection"] == .string("biometric"))
        #expect(app["keychainAccount"] == nil)
        #expect(app["private_key"] == nil)
        #expect(app["token"] == nil)
        let encoded = try AgentJSONCoding.encode(response.result!)
        let text = String(decoding: encoded, as: UTF8.self)
        #expect(!text.contains("keychain"))
        #expect(!text.contains("BEGIN"))
        #expect(!text.contains("ghs_"))
        #expect(!text.contains("organization_slug"))
        #expect(!text.contains("clientSecret"))
        #expect(!text.contains("clientId"))
    }

    // MARK: - Authorizers

    // MARK: - Wire

    @Test func statusOverTheChannelListsSharedAIGrants() async throws {
        let h = BrokerHarness()
        let handler = BrokerRequestHandler(broker: h.broker)
        let empty = await handler.handle(AgentRequest(id: "s0", op: AgentOp.status), from: Self.claudePeer)
        guard case .object(let emptyObject)? = empty.result,
              case .array(let emptyGrants)? = emptyObject["grants"]
        else {
            Issue.record("unexpected status \(empty)")
            return
        }
        #expect(empty.id == "s0")
        #expect(emptyGrants.isEmpty)
        #expect(emptyObject["server"] == VersionLine.versionObject(VersionLine.processServerFields()))

        _ = try await h.token(Self.grokPeer, repo: "gate425").get()
        let claudeSeesShared = await handler.handle(AgentRequest(id: "s1", op: AgentOp.status), from: Self.claudePeer)
        guard case .object(let claudeResult)? = claudeSeesShared.result,
              case .array(let claudeGrants)? = claudeResult["grants"],
              case .object(let shared)? = claudeGrants.first
        else {
            Issue.record("unexpected status \(claudeSeesShared)")
            return
        }
        #expect(claudeGrants.count == 1)
        #expect(shared["owner"] == .string("acme"))
        #expect(shared["provider"] == .string("github"))
        #expect(shared["client"] == .string("grok"))
        #expect(shared["token"] == nil)
        #expect(shared["grant_id"] != nil)
        #expect(shared["grant_expires_at"] != nil)
        #expect(shared["served_without_prompt"] == .bool(true))
        #expect(shared["expires_at"] != nil)
        #expect(claudeResult["server"] == VersionLine.versionObject(VersionLine.processServerFields()))

        let grok = await handler.handle(AgentRequest(id: "s2", op: AgentOp.status), from: Self.grokPeer)
        guard case .object(let result)? = grok.result, case .array(let grants)? = result["grants"] else {
            Issue.record("unexpected status \(grok)")
            return
        }
        #expect(grants.count == 1)

        let unattributedPeer = AgentPeer(pid: 9, client: .unattributed(pid: 9, startTime: 1))
        let unattributed = await handler.handle(AgentRequest(id: "s3", op: AgentOp.status), from: unattributedPeer)
        guard case .object(let unattributedObject)? = unattributed.result,
              case .array(let unattributedGrants)? = unattributedObject["grants"]
        else {
            Issue.record("unexpected status \(unattributed)")
            return
        }
        #expect(unattributed.id == "s3")
        #expect(unattributedGrants.count == 1)
        #expect(unattributedGrants.first == claudeGrants.first)
        #expect(unattributedObject["server"] == VersionLine.versionObject(VersionLine.processServerFields()))
    }

    // MARK: - App selection

    @Test func appByIdAndByAliasResolves() async throws {
        let apps = Self.sampleApps()
        let h = BrokerHarness(listApps: { apps })
        let byID = try await h.token(Self.claudePeer, repo: "gate425", app: "11111").get()
        #expect(h.authorizer.callCount == 1)
        #expect(h.authorizer.requests.first?.appID == "11111")
        #expect(h.authorizer.requests.first?.appAlias == "work")
        #expect(byID.repositories == ["gate425"])
        let mint = try #require(h.minters.all.first?.calls.first)
        #expect(mint.preferredApp == apps[0].id)
        #expect(mint.preferredAppLabel == "work")

        let byAlias = try await h.token(Self.claudePeer, repo: "tools", app: "personal").get()
        #expect(h.authorizer.callCount == 2)
        #expect(h.authorizer.requests.last?.appID == "22222")
        #expect(h.authorizer.requests.last?.appAlias == "personal")
        let secondMint = try #require(h.minters.all.last?.calls.first)
        #expect(secondMint.preferredApp == apps[1].id)
        #expect(byAlias.repositories == ["tools"])
    }

    @Test func statusListsAutomaticAndNamedGrantsForTheSameResolvedApp() async throws {
        let apps = Self.sampleApps()
        let h = BrokerHarness(listApps: { apps })
        h.minters.setAutomaticallyServingApp(apps[0].id)

        let automatic = try await h.token(Self.claudePeer, repo: "gate425").get()
        let named = try await h.token(Self.claudePeer, repo: "gate425", app: "work").get()
        #expect(automatic.token != named.token)
        let active = await h.broker.snapshot().grants
        #expect(active.count == 2)
        #expect(active.allSatisfy { $0.appID == "11111" && $0.appAlias == "work" })
        let status = await h.broker.status(for: Self.claude)
        #expect(Set(status.map(\.id)) == Set(active.map(\.id)))
    }

    @Test(arguments: ["work", "11111"])
    func ambiguousAppSelectorsAreRejectedBeforeApproval(selector: String) async {
        var records = Self.sampleApps()
        records[1].alias = selector
        let apps = records
        let h = BrokerHarness(listApps: { apps })

        let token = await h.token(Self.claudePeer, repo: "gate425", app: selector)
        let repositories = await h.broker.repositories(
            ValidatedRepositoriesArguments(owner: "acme", app: selector),
            reason: nil,
            peer: Self.claudePeer
        )
        for error in [token.failure, repositories.failure] {
            #expect(error?.code == .badRequest)
            #expect(error?.message.localizedCaseInsensitiveContains("ambiguous") == true)
            #expect(error?.message.contains("Settings") == true)
        }
        #expect(h.authorizer.callCount == 0)
        #expect(h.minters.all.isEmpty)
    }

    @Test func appIDAndAliasOnTheSameRecordAreOneMatch() async throws {
        var records = Self.sampleApps()
        records[0].alias = records[0].appID
        let apps = records
        let h = BrokerHarness(listApps: { apps })

        _ = try await h.token(Self.claudePeer, repo: "gate425", app: "11111").get()
        #expect(h.minters.all.first?.calls.first?.preferredApp == apps[0].id)
    }

    @Test func unknownAppIsBadRequestNamingCatalog() async {
        let h = BrokerHarness(listApps: { Self.sampleApps() })
        let result = await h.token(Self.claudePeer, repo: "gate425", app: "missing")
        #expect(result.failure?.code == .badRequest)
        #expect(result.failure?.message.contains("catalog") == true)
        #expect(h.authorizer.callCount == 0)
        #expect(h.minters.all.isEmpty)
    }

    @Test func appNotInstalledNamesTheAppAndDoesNotFallBack() async throws {
        let apps = Self.sampleApps()
        let h = BrokerHarness(listApps: { apps })
        h.minters.setError(
            GitHubProviderError.notInstalled(owner: "acme", app: "work"),
            for: apps[0].id
        )
        let result = await h.token(Self.claudePeer, repo: "gate425", app: "11111")
        #expect(result.failure?.code == .appNotInstalled)
        #expect(result.failure?.message.contains("work") == true)
        #expect(result.failure?.message.contains("acme") == true)
        #expect(h.authorizer.callCount == 1)
        let calls = h.minters.all.flatMap(\.calls)
        #expect(calls.count == 1)
        #expect(calls.first?.preferredApp == apps[0].id)
    }

    /// A request naming an App gets its own login.
    @Test func namedAppGetsItsOwnLogin() async throws {
        let apps = Self.sampleApps()
        let h = BrokerHarness(listApps: { apps })
        let first = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "read"],
            app: "11111"
        ).get()
        #expect(h.authorizer.callCount == 1)
        #expect(first.repositories == ["gate425"])

        let second = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "read"],
            app: "22222"
        ).get()
        #expect(h.authorizer.callCount == 2)
        #expect(h.authorizer.requests.map(\.appID) == ["11111", "22222"])
        let preferred = h.minters.all.flatMap(\.calls).map(\.preferredApp)
        #expect(preferred == [apps[0].id, apps[1].id])
        #expect(second.token != first.token)

        let snap = await h.broker.snapshot()
        #expect(snap.grants.count == 2)
        #expect(Set(snap.grants.compactMap(\.appID)) == Set(["11111", "22222"]))
    }

    @Test func statusCarriesNewFieldsAndNeverAToken() async throws {
        let apps = Self.sampleApps()
        let h = BrokerHarness(listApps: { apps })
        let handler = BrokerRequestHandler(broker: h.broker)
        _ = try await h.token(Self.claudePeer, repo: "gate425", app: "work").get()
        let response = await handler.handle(AgentRequest(id: "s95", op: AgentOp.status), from: Self.claudePeer)
        guard case .object(let result)? = response.result,
              case .array(let grants)? = result["grants"],
              case .object(let grant)? = grants.first
        else {
            Issue.record("unexpected status \(response)")
            return
        }
        #expect(grants.count == 1)
        #expect(grant["token"] == nil)
        #expect(grant["grant_id"] != nil)
        #expect(grant["app_id"] == .string("11111"))
        #expect(grant["app_alias"] == .string("work"))
        #expect(grant["grant_expires_at"] == .string(h.clock.start.addingTimeInterval(4 * 3600).formatted(.iso8601)))
        #expect(grant["expires_at"] == .string(h.clock.start.addingTimeInterval(3600).formatted(.iso8601)))
        #expect(grant["served_without_prompt"] == .bool(true))
        let encoded = try AgentJSONCoding.encode(response.result!)
        let text = String(decoding: encoded, as: UTF8.self)
        #expect(!text.contains("ghs_"))
    }

    @Test func githubTokenOverTheChannel() async throws {
        let h = BrokerHarness()
        let handler = BrokerRequestHandler(broker: h.broker)
        let request = AgentRequest(
            id: "t1",
            op: AgentOp.githubToken,
            args: ["owner": .string("acme"), "repo": .string("gate425"), "ttl_hours": .number(2)],
            reason: "push a branch",
            client: "claude-but-untrusted"
        )
        let response = await handler.handle(request, from: Self.claudePeer)
        guard case .object(let result)? = response.result else {
            Issue.record("unexpected \(response)")
            return
        }
        #expect(response.id == "t1")
        #expect(Set(result.keys) == ["token", "expires_at", "repositories", "permissions", "grant_expires_at", "cached"])
        #expect(result["cached"] == .bool(false))
        #expect(result["repositories"] == .array([.string("gate425")]))
        #expect(result["grant_expires_at"] == .string(h.clock.start.addingTimeInterval(2 * 3600).formatted(.iso8601)))

        let bad = await handler.handle(
            AgentRequest(id: "t2", op: AgentOp.githubToken, args: ["owner": .string("acme"), "db": .string("x")]),
            from: Self.claudePeer
        )
        #expect(bad.error?.knownCode == .badRequest)
        #expect(bad.id == "t2")
    }

    // MARK: - repositories

    @Test func repositoriesWithoutLiveGrantRefusesAndSkipsAuthorizer() async throws {
        let h = BrokerHarness()
        let handler = BrokerRequestHandler(broker: h.broker)
        let response = await handler.handle(
            AgentRequest(
                id: "r0",
                op: AgentOp.repositories,
                args: ["owner": .string("acme")],
                reason: "list repos"
            ),
            from: Self.claudePeer
        )
        #expect(response.ok == false)
        #expect(response.error?.knownCode == .notFound)
        #expect(response.error?.message.contains("github_token") == true)
        #expect(h.authorizer.callCount == 0)
        #expect(h.minters.all.isEmpty)
        #expect(h.audit.records.isEmpty)
    }

    @Test func repositoriesWithLiveGrantListsNamesWithoutApprovalOrToken() async throws {
        let h = BrokerHarness()
        h.minters.setListRepositoryNames(["alpha", "beta", "delta"])
        _ = try await h.token(
            Self.claudePeer,
            repo: "gate425",
            permissions: ["contents": "read"]
        ).get()
        let authorizerAfterLogin = h.authorizer.callCount
        #expect(authorizerAfterLogin == 1)

        let handler = BrokerRequestHandler(broker: h.broker)
        let response = await handler.handle(
            AgentRequest(
                id: "r1",
                op: AgentOp.repositories,
                args: ["owner": .string("acme")],
                reason: "list under grant"
            ),
            from: Self.claudePeer
        )
        guard case .object(let result)? = response.result else {
            Issue.record("unexpected \(response)")
            return
        }
        #expect(h.authorizer.callCount == authorizerAfterLogin)
        #expect(result["owner"] == .string("acme"))
        #expect(result["repositories"] == .array([.string("alpha"), .string("beta"), .string("delta")]))
        #expect(result["truncated"] == .bool(false))
        #expect(result["token"] == nil)
        let encoded = try AgentJSONCoding.encode(response.result!)
        #expect(!String(decoding: encoded, as: UTF8.self).contains("ghs_"))

        let listCall = try #require(h.minters.all.first?.listCalls.last)
        // Login grant is owner-wide at the normal tier; mint must not widen past that.
        #expect(listCall.repositories == nil)
        #expect(listCall.permissions == BrokerTests.policy.normal.mapValues(\.rawValue))
        #expect(h.audit.records.count >= 2)
        #expect(h.audit.records.last?.repositories == ["alpha", "beta", "delta"])
        #expect(h.audit.records.last?.authorizedNow == false)
        #expect(!h.audit.records.last!.tokenFingerprint.isEmpty)
    }

    @Test func repositoriesMintStaysInsideApprovedElevationScope() async throws {
        let h = BrokerHarness()
        h.minters.setListRepositoryNames(["gate425", "other"])
        // Elevation: named repos above the normal ceiling (workflows is outside normal).
        _ = try await h.token(
            Self.claudePeer,
            repos: ["gate425", "tools"],
            permissions: ["workflows": "write"]
        ).get()
        #expect(h.authorizer.callCount == 1)

        let reply = try await h.broker.repositories(
            ValidatedRepositoriesArguments(owner: "acme", app: nil),
            reason: "scope check",
            peer: Self.claudePeer
        ).get()
        #expect(reply.repositories == ["gate425", "other"])
        let listCall = try #require(h.minters.all.last?.listCalls.last)
        #expect(listCall.repositories == ["gate425", "tools"])
        #expect(listCall.permissions == ["workflows": "write"])
        #expect(h.authorizer.callCount == 1)
    }

    @Test func repositoriesPaginationAcrossTwoPagesIsTruncatedAtCap() async throws {
        let h = BrokerHarness()
        let many = (1...1005).map { "repo-\($0)" }
        h.minters.setListRepositoryNames(many)
        _ = try await h.token(Self.claudePeer, repo: "gate425").get()

        // FakeMinter applies the caller's limit; broker always passes the API cap.
        let reply = try await h.broker.repositories(
            ValidatedRepositoriesArguments(owner: "acme", app: nil),
            reason: "page",
            peer: Self.claudePeer
        ).get()
        #expect(reply.repositories.count == GitHubAPIClient.installationRepositoriesCap)
        #expect(reply.truncated == true)
        #expect(reply.repositories.first == "repo-1")
        #expect(reply.repositories.last == "repo-1000")
    }

    @Test func argumentValidation() throws {
        let parsed = try ValidatedGitHubTokenArguments.parse([
            "owner": .string("Acme-Corp"),
            "repo": .string("my.repo_1"),
            "permissions": .object(["contents": .string("write")]),
            "ttl_hours": .number(8),
        ])
        #expect(parsed == ValidatedGitHubTokenArguments(
            owner: "Acme-Corp",
            repo: "my.repo_1",
            repos: nil,
            permissions: ["contents": .write],
            ttlHours: 8,
            app: nil
        ))
        let minimal = try ValidatedGitHubTokenArguments.parse(["owner": .string("acme"), "repo": .null, "permissions": .object([:])])
        #expect(minimal == ValidatedGitHubTokenArguments(
            owner: "acme",
            repo: nil,
            repos: nil,
            permissions: nil,
            ttlHours: nil,
            app: nil
        ))
        let multi = try ValidatedGitHubTokenArguments.parse([
            "owner": .string("acme"),
            "repos": .array([.string("alpha"), .string("beta")]),
            "permissions": .object(["contents": .string("read")]),
        ])
        #expect(multi.repos == ["alpha", "beta"])
        #expect(multi.requestedRepositories == ["alpha", "beta"])
        #expect(multi.repo == nil)
        let withApp = try ValidatedGitHubTokenArguments.parse([
            "owner": .string("acme"),
            "app": .string("work"),
            "permissions": .object(["contents": .string("read")]),
        ])
        #expect(withApp.app == "work")

        let refused: [[String: AgentJSON]?] = [
            nil,
            ["owner": .string("")],
            ["owner": .string("-acme")],
            ["owner": .string("ac me")],
            ["owner": .string(String(repeating: "a", count: 40))],
            ["owner": .number(1)],
            ["owner": .string("acme"), "repo": .string("acme/gate425")],
            ["owner": .string("acme"), "repo": .string("..")],
            ["owner": .string("acme"), "repo": .string("a\nb")],
            ["owner": .string("acme"), "repo": .string("a"), "repos": .array([.string("b")])],
            ["owner": .string("acme"), "repos": .array([])],
            ["owner": .string("acme"), "repos": .array((0..<11).map { .string("r\($0)") })],
            ["owner": .string("acme"), "repos": .array([.string("a"), .string("A")])],
            ["owner": .string("acme"), "repos": .array([.string("bad/name")])],
            ["owner": .string("acme"), "repos": .string("alone")],
            ["owner": .string("acme"), "permissions": .object(["contents": .string("owner")])],
            ["owner": .string("acme"), "permissions": .object(["Contents!": .string("read")])],
            ["owner": .string("acme"), "permissions": .array([])],
            ["owner": .string("acme"), "ttl_hours": .number(1.5)],
            ["owner": .string("acme"), "ttl_hours": .number(0)],
            ["owner": .string("acme"), "ttl_hours": .string("4")],
            ["owner": .string("acme"), "extra": .bool(true)],
        ]
        for args in refused {
            #expect(throws: BrokerFailure.self, "\(String(describing: args))") {
                try ValidatedGitHubTokenArguments.parse(args)
            }
        }
    }

    @Test func reposListReachesPolicyAndMint() async throws {
        let h = BrokerHarness()
        let reply = try await h.token(
            Self.claudePeer,
            repos: ["gate425", "tools"],
            permissions: ["contents": "read"]
        ).get()
        #expect(Set(reply.repositories) == Set(["gate425", "tools"]))
        let minted = try #require(h.minters.all.first?.calls.first)
        #expect(minted.repositories == ["gate425", "tools"])
        #expect(h.authorizer.requests.first?.repositories == ["gate425", "tools"])
        let grant = try #require(await h.broker.snapshot().grants.first)
        #expect(grant.repositories == ["*"])
        #expect(grant.permissions == Self.normalPermissionStrings)
    }

    // MARK: - Fixtures

    static func agent(_ displayName: String, _ path: String) -> AgentClientIdentity {
        AgentClientIdentity(key: "agent:\(path)", kind: .agentCLI, displayName: displayName, detail: path)
    }

    static func agentPeer(_ displayName: String, _ path: String) -> AgentPeer {
        AgentPeer(pid: 4343, client: agent(displayName, path))
    }

    static let claude = agent("Claude Code", "/Users/owner/.local/share/claude/versions/*/claude")
    static let grok = agent("Grok", "/Users/owner/.grok/bin/grok")
    static let claudePeer = AgentPeer(pid: 4242, client: claude)
    static let grokPeer = AgentPeer(pid: 4243, client: grok)

    // MARK: - infisical_token

    @Test func infisicalLoginIsPerIdentityAndDoesNotShareAGitHubGrant() async throws {
        let prod = Self.identityRecord(Self.identityA, alias: "prod")
        let eu = Self.identityRecord(Self.identityB, alias: nil, displayHost: "eu.infisical.com")
        let box = MutableBox([prod, eu])
        let h = BrokerHarness(identities: { @Sendable in box.value })

        _ = try await h.token(Self.claudePeer, repo: "gate425").get()
        #expect(h.authorizer.callCount == 1)
        #expect(h.authorizer.requests[0].opensOwnCredential == false)

        let first = try await h.infisical(identity: "PROD").get()
        #expect(h.authorizer.callCount == 2)
        #expect(h.authorizer.requests[1].opensOwnCredential == true)
        #expect(h.authorizer.requests[1].loginTitleOwner == "Infisical · prod")
        #expect(h.authorizer.requests[1].owner == "prod")
        #expect(h.authorizer.requests[1].repositories.isEmpty)
        #expect(first.displayName == "prod")
        #expect(first.host == "app.infisical.com")
        #expect(first.identityID == prod.id)
        #expect(await h.keys.loads == 1, "the GitHub login loaded the App key once")
        #expect(h.infisicalSecrets.loads == 1)

        let second = try await h.infisical(identity: prod.id.uuidString).get()
        #expect(h.authorizer.callCount == 2, "the same identity reuses the grant")
        #expect(h.audit.records.filter { $0.provider == .infisical }.map(\.grantID) == [Self.firstGrantID(h), Self.firstGrantID(h)])
        #expect(second.token != first.token)
        #expect(h.infisicalSecrets.loads == 1)

        let other = try await h.infisical(identity: "eu.infisical.com").get()
        #expect(h.authorizer.callCount == 3)
        #expect(other.identityID == eu.id)
        #expect(other.displayName == "eu.infisical.com")
        #expect(await h.broker.snapshot().grants.count == 3)

        _ = try await h.token(Self.claudePeer, repo: "other").get()
        #expect(h.authorizer.callCount == 3, "the GitHub login still covers a later GitHub request")
        #expect(await h.keys.loads == 1)
    }

    @Test func leavingMixedModeEndsAnApprovedGrantStillLoadingItsKey() async {
        let h = BrokerHarness(script: .steps([.verify, .hang]))
        let load = FakeGate()
        await h.keys.setLoadGate(load)
        let approved = Task { await h.token(Self.claudePeer) }
        while await h.keys.loadWaits == 0 { await Task.yield() }
        let waiting = Task { await h.token(Self.claudePeer, owner: "globex") }
        while h.authorizer.callCount < 2 { await Task.yield() }

        let leaving = Task { await h.broker.endAllAndDenyPending() }
        #expect(await waiting.value.failure?.code == .denied, "the waiting request is denied")
        load.open()
        await leaving.value

        #expect(await approved.value.failure?.code == .denied)
        #expect(await h.broker.snapshot().grants.isEmpty)
    }

    @Test func leavingMixedModeEndsLiveGrantsBeforeWaitingForALoad() async throws {
        let h = BrokerHarness(script: .steps([.verify, .verify, .hang]))
        _ = try await h.token(Self.claudePeer).get()
        await h.keys.drop()
        let load = FakeGate()
        await h.keys.setLoadGate(load)
        let approved = Task { await h.token(Self.claudePeer, owner: "globex") }
        while await h.keys.loadWaits == 0 { await Task.yield() }
        let waiting = Task { await h.token(Self.claudePeer, owner: "initech") }
        while h.authorizer.callCount < 3 { await Task.yield() }

        let leaving = Task { await h.broker.endAllAndDenyPending() }
        _ = await waiting.value
        #expect(await h.broker.snapshot().grants.isEmpty, "gone while the load is still running")
        load.open()
        await leaving.value

        #expect(await approved.value.failure?.code == .denied)
        #expect(await h.broker.snapshot().grants.isEmpty)
    }

    @Test func aRequestFromBeforeLeavingMixedModeAsksForNothingAfterIt() async {
        let h = BrokerHarness()
        let held = FakeGate()
        await h.keys.setFactorGate(held)
        let early = Task { await h.token(Self.claudePeer) }
        while await h.keys.factorAsks == 0 { await Task.yield() }

        await h.broker.endAllAndDenyPending()
        held.open()

        #expect(await early.value.failure?.code == .denied)
        #expect(h.authorizer.callCount == 0)
        #expect(await h.broker.snapshot().grants.isEmpty)
    }

    @Test func aWiderRequestBehindADeniedOneOpensNoSheetAfterLeavingMixedMode() async {
        let h = BrokerHarness(script: .steps([.hang, .verify]))
        let first = Task { await h.token(Self.claudePeer, permissions: ["workflows": "write"]) }
        while h.authorizer.callCount == 0 { await Task.yield() }
        let wider = Task {
            await h.token(Self.claudePeer, permissions: ["workflows": "write", "administration": "write"])
        }
        while await h.keys.factorAsks < 2 { await Task.yield() }

        await h.broker.endAllAndDenyPending()

        #expect(await first.value.failure?.code == .denied)
        #expect(await wider.value.failure?.code == .denied)
        #expect(h.authorizer.callCount == 1)
        #expect(await h.broker.snapshot().grants.isEmpty)
    }

    @Test func infisicalResolveRefusals() async {
        let missing = BrokerHarness()
        let none = await missing.infisical()
        #expect(none.failure?.code == .notConfigured)
        #expect(none.failure?.message.contains("Settings › Sources") == true)
        #expect(missing.authorizer.callCount == 0)

        let two = BrokerHarness(identities: { @Sendable in
            [Self.identityRecord(Self.identityA), Self.identityRecord(Self.identityB, alias: "other")]
        })
        let ambiguous = await two.infisical()
        #expect(ambiguous.failure?.code == .badRequest)
        #expect(ambiguous.failure?.message.contains("catalog") == true)
        #expect(two.authorizer.callCount == 0)

        let one = BrokerHarness(identities: { @Sendable in [Self.identityRecord(Self.identityA)] })
        let unknown = await one.infisical(identity: "no-such")
        #expect(unknown.failure?.code == .badRequest)
        #expect(unknown.failure?.message.contains("no-such") == true)
        #expect(unknown.failure?.message.contains("catalog") == true)
        #expect(one.authorizer.callCount == 0)
    }

    @Test func infisicalUnavailableBiometryIsNoBiometry() async {
        let h = BrokerHarness(script: .unavailable, identities: { @Sendable in [Self.identityRecord(Self.identityA)] })
        let result = await h.infisical()
        #expect(result.failure?.code == .noBiometry)
        #expect(result.failure?.message.contains("no Touch ID") == true)
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(h.authorizer.requests.first?.opensOwnCredential == true)
    }

    @Test func infisicalGrantDoesNotLoadOrHoldTheGitHubKey() async throws {
        let prod = Self.identityRecord(Self.identityA)
        let h = BrokerHarness(identities: { @Sendable in [prod] })
        _ = try await h.infisical().get()
        #expect(await h.keys.loads == 0)
        #expect(await h.keys.loaded == false)
        #expect(h.infisicalSecrets.loads == 1)

        _ = try await h.token(Self.claudePeer, repo: "gate425").get()
        #expect(await h.keys.loaded == true)
        let githubID = try #require(await h.broker.snapshot().grants.first { $0.provider == .github }?.id)
        await h.broker.endGrant(id: githubID)
        #expect(await h.keys.loaded == false)
        #expect(await h.keys.drops == 1)
        let left = await h.broker.snapshot().grants
        #expect(left.count == 1)
        #expect(left.first?.provider == .infisical)
        #expect(h.infisicalMinters.endCallCount == 0)
    }

    @Test func infisicalGrantExpiryEndsTheMinterOnce() async throws {
        let h = BrokerHarness(identities: { @Sendable in [Self.identityRecord(Self.identityA)] })
        _ = try await h.infisical().get()
        h.clock.advance(seconds: 4 * 3600)
        await h.broker.endExpiredGrants()
        try await eventually { h.infisicalMinters.endCallCount == 1 }
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(h.infisicalMinters.endCallCount == 1)
    }

    @Test func infisicalEndAndEndAllCallEndGrantOnce() async throws {
        let ended = BrokerHarness(identities: { @Sendable in [Self.identityRecord(Self.identityA)] })
        _ = try await ended.infisical().get()
        let id = try #require(await ended.broker.snapshot().grants.first?.id)
        await ended.broker.endGrant(id: id)
        try await eventually { ended.infisicalMinters.endCallCount == 1 }
        #expect(ended.infisicalMinters.endCallCount == 1)

        let all = BrokerHarness(identities: { @Sendable in [Self.identityRecord(Self.identityA)] })
        _ = try await all.infisical().get()
        await all.broker.endAll()
        try await eventually { all.infisicalMinters.endCallCount == 1 }
        #expect(all.infisicalMinters.endCallCount == 1)
        #expect(await all.broker.snapshot().grants.isEmpty)
    }

    @Test func infisicalEndForHostLeavesGrantEndForIdentityEndsIt() async throws {
        let relayID = UUID().uuidString
        let hosted = BrokerHarness(identities: { @Sendable in [Self.identityRecord(Self.identityA)] })
        _ = try await hosted.infisical(host: relayID, relayName: "mini").get()
        #expect(hosted.audit.records.first?.host == relayID)
        await hosted.broker.endGrants(forHost: relayID)
        #expect(hosted.infisicalMinters.endCallCount == 0)
        #expect(await hosted.broker.snapshot().grants.count == 1)

        let prod = Self.identityRecord(Self.identityA, alias: "prod")
        let eu = Self.identityRecord(Self.identityB, alias: nil, displayHost: "eu.infisical.com")
        let h = BrokerHarness(identities: { @Sendable in [prod, eu] })
        _ = try await h.token(Self.claudePeer, repo: "gate425").get()
        _ = try await h.infisical(identity: prod.id.uuidString).get()
        _ = try await h.infisical(identity: eu.id.uuidString).get()
        await h.broker.endGrants(forInfisicalIdentity: prod.id)
        try await eventually { h.infisicalMinters.endCallCount == 1 }
        #expect(h.infisicalMinters.endCallCount == 1)
        let left = await h.broker.snapshot().grants
        #expect(left.count == 2)
        #expect(left.contains { $0.provider == .github })
        #expect(left.contains { $0.provider == .infisical && $0.owner == "eu.infisical.com" })
    }

    @Test func infisicalEndForIdentityDeniesAPendingSheet() async throws {
        let prod = Self.identityRecord(Self.identityA, alias: "prod")
        let h = BrokerHarness(script: .gated, identities: { @Sendable in [prod] })
        let task = Task { await h.infisical() }
        try await eventually { h.authorizer.callCount == 1 }
        await h.broker.endGrants(forInfisicalIdentity: prod.id)
        h.authorizer.release()
        let result = await task.value
        #expect(result.failure?.code == .denied)
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(h.infisicalMinters.all.isEmpty)
    }

    @Test func infisicalRemovedBeforeIssueIsNotConfigured() async {
        let prod = Self.identityRecord(Self.identityA, alias: "prod")
        let box = MutableBox([prod])
        let h = BrokerHarness(identities: { @Sendable in box.value })
        h.authorizer.onFirstAuthorize = { box.value = [] }
        let result = await h.infisical()
        #expect(result.failure?.code == .notConfigured)
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(h.infisicalSecrets.loads == 0)
    }

    @Test func infisicalReplyExpiryIsMinOfTokenAndGrant() async throws {
        let h = BrokerHarness(identities: { @Sendable in [Self.identityRecord(Self.identityA, alias: "prod")] })
        h.infisicalMinters.setTokenLifetime(8 * 3600)
        let reply = try await h.infisical().get()
        let grantExpiry = h.clock.start.addingTimeInterval(4 * 3600)
        let tokenExpiry = h.clock.start.addingTimeInterval(8 * 3600)
        #expect(reply.expiresAt == grantExpiry)
        #expect(reply.grantExpiresAt == grantExpiry)
        let audit = try #require(h.audit.records.first)
        #expect(audit.provider == .infisical)
        #expect(audit.owner == "prod")
        #expect(audit.repositories.isEmpty)
        #expect(audit.permissions.isEmpty)
        #expect(audit.host == nil)
        #expect(audit.tokenExpiresAt == tokenExpiry)
        let summary = try #require(await h.broker.snapshot().grants.first)
        #expect(summary.tokenExpiresAt == grantExpiry)
        #expect(summary.expiresAt == grantExpiry)
        let status = await h.broker.status(for: Self.claude)
        #expect(status.first?.tokenExpiresAt == grantExpiry)
        #expect(UnifiedLogAuditSink.message(for: audit).hasPrefix("infisical_token served:"))
        #expect(UnifiedLogAuditSink.message(for: audit).contains(audit.tokenFingerprint))
    }

    @Test func infisicalRelayedRequestPutsHostInAuditNotTheKey() async throws {
        let relayID = UUID().uuidString
        let prod = Self.identityRecord(Self.identityA, alias: "prod", displayHost: "app.infisical.com")
        let h = BrokerHarness(identities: { @Sendable in [prod] })
        let reply = try await h.infisical(host: relayID, relayName: "mini").get()
        #expect(reply.host == "app.infisical.com")
        #expect(h.authorizer.requests.first?.relayHost == "mini")
        #expect(h.authorizer.requests.first?.loginTitleOwner == "Infisical · prod")
        let audit = try #require(h.audit.records.first)
        #expect(audit.host == relayID)
        #expect(audit.relayName == "mini")
        #expect(audit.provider == .infisical)
        let localStatus = await h.broker.status(for: Self.claude)
        let relayStatus = await h.broker.status(for: Self.claude, host: relayID)
        #expect(localStatus.count == 1)
        #expect(relayStatus.count == 1)
        #expect(localStatus.first?.id == relayStatus.first?.id)
        #expect(localStatus.first?.host == relayID)
        let expected = GrantKey.make(
            for: Self.claude,
            subject: .infisical(identityID: prod.id),
            tier: .login,
            host: relayID
        )
        #expect(expected.rendered == "infisical:\(prod.id.uuidString.lowercased())|tier:login")
        #expect(!expected.belongsToHost(relayID))
        #expect(expected.host == nil)
    }

    @Test func catalogListsInfisicalIdentitiesWithoutSecrets() async throws {
        let prod = Self.identityRecord(Self.identityA, alias: "prod", displayHost: "app.infisical.com")
        let h = BrokerHarness(identities: { @Sendable in [prod] })
        let handler = BrokerRequestHandler(broker: h.broker)
        let response = await handler.handle(AgentRequest(id: "c146", op: AgentOp.catalog, reason: "look"), from: Self.claudePeer)
        guard case .object(let result)? = response.result,
              case .array(let identities)? = result["infisical"],
              case .object(let identity)? = identities.first
        else {
            Issue.record("unexpected \(response)")
            return
        }
        #expect(identities.count == 1)
        #expect(Set(identity.keys) == ["id", "display_name", "host"])
        #expect(identity["id"] == .string(prod.id.uuidString.lowercased()))
        #expect(identity["display_name"] == .string("prod"))
        #expect(identity["host"] == .string("app.infisical.com"))
        let text = String(decoding: try AgentJSONCoding.encode(response.result!), as: UTF8.self)
        #expect(!text.contains("organization_slug"))
        #expect(!text.contains("clientSecret"))
        #expect(!text.contains("clientId"))
    }

    @Test func statusListsInfisicalProviderAndLabel() async throws {
        let prod = Self.identityRecord(Self.identityA, alias: "prod")
        let h = BrokerHarness(identities: { @Sendable in [prod] })
        let handler = BrokerRequestHandler(broker: h.broker)
        _ = try await h.token(Self.claudePeer, repo: "gate425").get()
        _ = try await h.infisical().get()
        let response = await handler.handle(AgentRequest(id: "s146", op: AgentOp.status), from: Self.claudePeer)
        guard case .object(let result)? = response.result, case .array(let grants)? = result["grants"] else {
            Issue.record("unexpected \(response)")
            return
        }
        #expect(grants.count == 2)
        let providers = grants.compactMap { grant -> String? in
            guard case .object(let object) = grant else { return nil }
            return object["provider"]?.stringValue
        }
        #expect(Set(providers) == ["github", "infisical"])
        let infisical = try #require(grants.compactMap { grant -> [String: AgentJSON]? in
            guard case .object(let object) = grant, object["provider"] == .string("infisical") else { return nil }
            return object
        }.first)
        #expect(infisical["owner"] == .string("prod"))
        #expect(infisical["repositories"] == .array([]))
        #expect(infisical["permissions"] == .object([:]))
        #expect(infisical["token"] == nil)
    }

    @Test func infisicalMintErrorUsesProviderCode() async throws {
        let h = BrokerHarness(identities: { @Sendable in [Self.identityRecord(Self.identityA)] })
        h.infisicalMinters.setError(InfisicalProviderError.upstream(status: 401, message: "unauthorized"))
        let result = await h.infisical()
        #expect(result.failure?.code == .upstreamError)
        #expect(result.failure?.message.contains("401") == true)
        #expect(result.failure?.message.contains("unauthorized") == true)
        #expect(await h.broker.snapshot().grants.count == 1, "a mint failure does not end the grant")
    }

    @Test func infisicalGrantEndedFromTheMinterIsDenied() async throws {
        let h = BrokerHarness(identities: { @Sendable in [Self.identityRecord(Self.identityA)] })
        h.infisicalMinters.setError(InfisicalProviderError.grantEnded)
        let result = await h.infisical()
        #expect(InfisicalProviderError.grantEnded.code == .denied)
        #expect(result.failure?.code == .denied)
        #expect(result.failure?.message == "Infisical grant has ended")
    }

    /// The sheet shows the UserDefaults label. The blob keeps the alias written at import.
    /// A rewritten alias must not receive a token, and the minter is never built.
    @Test func tamperedInfisicalAliasIsDeniedAndUntamperedIssues() async throws {
        let shown = Self.identityRecord(
            Self.identityB,
            alias: "staging",
            displayHost: "https://eu.infisical.com"
        )
        let tampered = BrokerHarness(identities: { @Sendable in [shown] })
        tampered.infisicalSecrets.pin(
            try FakeInfisicalSecretSource.credential(alias: "prod", displayHost: shown.displayHost)
        )
        let denied = await tampered.infisical(identity: shown.id.uuidString)
        #expect(denied.failure?.code == .denied)
        #expect(denied.failure?.message == "This Infisical identity's record changed since it was imported. Re-import it in Gate425 Settings › Sources.")
        #expect(await tampered.broker.snapshot().grants.isEmpty)
        #expect(tampered.infisicalMinters.all.isEmpty)
        #expect(tampered.infisicalSecrets.loads == 1)
        let line = InfisicalImportMismatchLog.line(identityID: shown.id)
        #expect(line == "infisical identity \(shown.id.uuidString.lowercased()) record changed since import")
        #expect(!line.contains("prod"))
        #expect(!line.contains("staging"))
        #expect(!line.contains("client-secret"))
        #expect(!line.contains("eu.infisical.com"))
        #expect(tampered.authorizer.requests.first?.infisicalAlias == "staging")
        #expect(tampered.authorizer.requests.first?.infisicalDisplayHost == shown.displayHost)
        #expect(tampered.authorizer.requests.first?.loginTitleOwner == "Infisical · staging")

        let hostShown = Self.identityRecord(Self.identityA, alias: "prod", displayHost: "https://app.infisical.com")
        let hostTamper = BrokerHarness(identities: { @Sendable in [hostShown] })
        hostTamper.infisicalSecrets.pin(
            try FakeInfisicalSecretSource.credential(alias: "prod", displayHost: "https://evil.example")
        )
        let hostDenied = await hostTamper.infisical()
        #expect(hostDenied.failure?.code == .denied)
        #expect(hostTamper.infisicalMinters.all.isEmpty)

        let prod = Self.identityRecord(Self.identityA, alias: "prod", displayHost: "https://app.infisical.com")
        let untampered = BrokerHarness(identities: { @Sendable in [prod] })
        let reply = try await untampered.infisical().get()
        #expect(reply.identityID == prod.id)
        #expect(untampered.infisicalMinters.all.count == 1)
        #expect(await untampered.broker.snapshot().grants.count == 1)
    }

    @Test func hasLiveGitHubGrantIgnoresInfisical() async throws {
        let h = BrokerHarness(identities: { @Sendable in [Self.identityRecord(Self.identityA)] })
        #expect(await h.broker.hasLiveGitHubGrant() == false)
        _ = try await h.infisical().get()
        #expect(await h.broker.hasLiveGitHubGrant() == false)
        _ = try await h.token(Self.claudePeer, repo: "gate425").get()
        #expect(await h.broker.hasLiveGitHubGrant() == true)
        let githubID = try #require(await h.broker.snapshot().grants.first { $0.provider == .github }?.id)
        await h.broker.endGrant(id: githubID)
        #expect(await h.broker.hasLiveGitHubGrant() == false)
        #expect(await h.broker.snapshot().grants.contains { $0.provider == .infisical })
    }

    /// Issue is queued behind a key load. Remove (the identity list) happens before that body runs.
    @Test func infisicalIssueQueuedBehindKeyLoadRefusesARemovedIdentity() async throws {
        let prod = Self.identityRecord(Self.identityA, alias: "prod")
        let box = MutableBox([prod])
        let h = BrokerHarness(identities: { @Sendable in box.value })
        let gate = FakeGate()
        await h.keys.setLoadGate(gate)
        let github = Task { await h.token(Self.claudePeer, repo: "gate425") }
        try await eventually { await h.keys.loadWaits >= 1 }
        let infisical = Task { await h.infisical() }
        try await eventually { h.authorizer.callCount == 2 && h.infisicalSecrets.loads == 0 }
        box.value = []
        gate.open()
        _ = try await github.value.get()
        let result = await infisical.value
        #expect(result.failure?.code == .notConfigured)
        #expect(h.infisicalSecrets.loads == 0)
        #expect(h.infisicalMinters.all.isEmpty)
        let left = await h.broker.snapshot().grants
        #expect(left.count == 1)
        #expect(left.first?.provider == .github)
    }

    @Test func infisicalSuccessInvalidatesTouchIDAuthorization() async throws {
        let h = BrokerHarness(identities: { @Sendable in [Self.identityRecord(Self.identityA)] })
        h.infisicalSecrets.setInvalidateOnLoad(false)
        _ = try await h.infisical().get()
        #expect(h.authorizer.issued.count == 1)
        #expect(h.authorizer.issued.allSatisfy { $0.isInvalidated })
    }

    /// After a grant, a rewritten UserDefaults `displayHost` must not change the reply host.
    @Test func infisicalTokenReplyHostStaysBlobHostWhenDisplayHostChanges() async throws {
        let blobHost = "https://app.infisical.com"
        let prod = Self.identityRecord(Self.identityA, alias: "prod", displayHost: blobHost)
        let box = MutableBox([prod])
        let h = BrokerHarness(identities: { @Sendable in box.value })
        h.infisicalSecrets.pin(
            try FakeInfisicalSecretSource.credential(alias: "prod", displayHost: blobHost)
        )
        let first = try await h.infisical().get()
        #expect(first.host == blobHost)

        box.value = [
            InfisicalIdentityRecord(
                id: prod.id,
                alias: prod.alias,
                displayHost: "https://evil.example",
                keychainAccount: prod.keychainAccount,
                importedAt: prod.importedAt
            )
        ]
        let second = try await h.infisical(identity: prod.id.uuidString).get()
        #expect(h.authorizer.callCount == 1, "grant reused after displayHost rewrite")
        #expect(second.host == blobHost)
        #expect(second.host != "https://evil.example")
    }

    /// GitHub import and `keyNotLoaded` end GitHub grants only. The import closure calls
    /// `endGitHubGrants`.
    @Test func endGitHubGrantsLeavesAnInfisicalGrantLive() async throws {
        let h = BrokerHarness(identities: { @Sendable in [Self.identityRecord(Self.identityA)] })
        _ = try await h.token(Self.claudePeer, repo: "gate425").get()
        _ = try await h.infisical().get()
        #expect(await h.keys.loaded == true)
        await h.broker.endGitHubGrants()
        let left = await h.broker.snapshot().grants
        #expect(left.count == 1)
        #expect(left.first?.provider == .infisical)
        #expect(h.infisicalMinters.endCallCount == 0)
        #expect(await h.keys.loaded == false)

        _ = try await h.token(Self.claudePeer, repo: "gate425").get()
        #expect(await h.broker.snapshot().grants.count == 2)
        h.minters.setError(VaultError.keyNotLoaded)
        let failed = await h.token(Self.claudePeer, repo: "other")
        #expect(failed.failure?.code == .internalError)
        #expect(failed.failure?.message == "The GitHub App key was unloaded; GitHub grants ended. Retry to authorize again.")
        let after = await h.broker.snapshot().grants
        #expect(after.count == 1)
        #expect(after.first?.provider == .infisical)
        #expect(h.infisicalMinters.endCallCount == 0)
    }

    // MARK: - kubernetes_token

    /// Mint failures must not collapse to a blank "could not be reached."
    @Test func kubernetesMintFailureMappingSurfacesKnownErrors() {
        let provider = Broker.failure(
            forKubernetesMint: KubernetesProviderError.clientIdentity(errSecItemNotFound)
        )
        #expect(provider.code == .internalError)
        #expect(provider.message.contains("\(errSecItemNotFound)"))
        #expect(!provider.message.contains("could not be reached"))

        let key = Broker.failure(forKubernetesMint: KubernetesKeyError.encrypted)
        #expect(key == BrokerFailure(.internalError, "Kubernetes client key is encrypted"))

        let timedOut = Broker.failure(forKubernetesMint: URLError(.timedOut))
        #expect(timedOut == BrokerFailure(.internalError, "Kubernetes timed out."))

        let cancelled = Broker.failure(forKubernetesMint: URLError(.cancelled))
        #expect(cancelled.message == "Kubernetes request was cancelled.")
        #expect(!cancelled.message.contains("http"))

        struct WeirdMintError: Error {}
        let unknown = Broker.failure(forKubernetesMint: WeirdMintError())
        #expect(unknown.code == .internalError)
        #expect(unknown.message.contains("WeirdMintError"))
        #expect(!unknown.message.contains("token"))
    }

    @Test func kubernetesLoginIsPerClusterAndSecondCallSkipsSheet() async throws {
        let prod = Self.clusterRecord(Self.clusterA, alias: "prod")
        let staging = Self.clusterRecord(Self.clusterB, alias: "staging")
        let box = MutableBox([prod, staging])
        let h = BrokerHarness(clusters: { @Sendable in box.value })

        let first = try await h.kubernetes(cluster: "PROD").get()
        #expect(h.authorizer.callCount == 1)
        #expect(h.authorizer.requests[0].opensOwnCredential == true)
        #expect(h.authorizer.requests[0].loginTitleOwner == "Kubernetes · prod")
        #expect(h.authorizer.requests[0].owner == "prod")
        #expect(h.authorizer.requests[0].repositories.isEmpty)
        #expect(first.alias == "prod")
        #expect(first.clusterID == prod.id)
        #expect(h.kubernetesSecrets.loads == 1)
        let expectedKey = GrantKey.make(
            for: Self.claude,
            subject: .kubernetes(clusterID: prod.id),
            tier: .login
        )
        #expect(expectedKey.rendered == "kubernetes:\(prod.id.uuidString.lowercased())|tier:login")
        let recent = await h.broker.snapshot().recentRequests
        #expect(recent.first?.op == AgentOp.kubernetesToken)
        #expect(recent.first?.target == "prod")
        #expect(recent.first?.outcome == .served)

        let second = try await h.kubernetes(cluster: prod.id.uuidString).get()
        #expect(h.authorizer.callCount == 1, "the same cluster reuses the grant")
        #expect(h.audit.records.filter { $0.provider == .kubernetes }.map(\.grantID) == [
            Self.firstKubernetesGrantID(h), Self.firstKubernetesGrantID(h),
        ])
        #expect(second.token != first.token)
        #expect(h.kubernetesSecrets.loads == 1)

        let other = try await h.kubernetes(cluster: "staging").get()
        #expect(h.authorizer.callCount == 2)
        #expect(other.clusterID == staging.id)
        #expect(other.alias == "staging")
        #expect(await h.broker.snapshot().grants.count == 2)
    }

    @Test func kubernetesResolveRefusals() async {
        let missing = BrokerHarness()
        let none = await missing.kubernetes()
        #expect(none.failure?.code == .notConfigured)
        #expect(none.failure?.message.contains("Settings › Sources") == true)
        #expect(missing.authorizer.callCount == 0)

        let two = BrokerHarness(clusters: { @Sendable in
            [Self.clusterRecord(Self.clusterA), Self.clusterRecord(Self.clusterB, alias: "other")]
        })
        let ambiguous = await two.kubernetes()
        #expect(ambiguous.failure?.code == .badRequest)
        #expect(ambiguous.failure?.message.contains("catalog") == true)
        #expect(two.authorizer.callCount == 0)

        let one = BrokerHarness(clusters: { @Sendable in [Self.clusterRecord(Self.clusterA)] })
        let unknown = await one.kubernetes(cluster: "no-such")
        #expect(unknown.failure?.code == .badRequest)
        #expect(unknown.failure?.message.contains("no-such") == true)
        #expect(unknown.failure?.message.contains("catalog") == true)
        #expect(one.authorizer.callCount == 0)
    }

    @Test func brokerRejectsExpiredKubernetesTokenBeforeRecordingDelivery() async throws {
        let prod = Self.clusterRecord(Self.clusterA, alias: "prod")
        let h = BrokerHarness(clusters: { @Sendable in [prod] })
        h.kubernetesMinters.setTokenLifetime(0)

        await #expect(throws: BrokerFailure(
            .upstreamError,
            "Kubernetes HTTP 200: token expirationTimestamp is already expired"
        )) {
            _ = try await h.kubernetes().get()
        }
        let snapshot = await h.broker.snapshot()
        #expect(snapshot.grants.first?.tokenExpiresAt == nil)
        #expect(snapshot.recentRequests.first?.outcome != .served)
        #expect(h.audit.records.filter { $0.provider == .kubernetes }.isEmpty)
    }

    @Test func kubernetesReplyInlineFieldsAndAuditPrefix() async throws {
        let prod = Self.clusterRecord(Self.clusterA, alias: "prod")
        let h = BrokerHarness(clusters: { @Sendable in [prod] })
        h.kubernetesMinters.setTokenLifetime(8 * 3600)
        let reply = try await h.kubernetes().get()
        let grantExpiry = h.clock.start.addingTimeInterval(4 * 3600)
        let tokenExpiry = h.clock.start.addingTimeInterval(8 * 3600)
        #expect(!reply.token.isEmpty)
        #expect(reply.server == "https://k8s.example:6443")
        #expect(reply.caData == Data(KubernetesFixtures.caPEM.utf8).base64EncodedString())
        #expect(reply.context == "prod")
        #expect(reply.expiresAt == grantExpiry)
        #expect(reply.grantExpiresAt == grantExpiry)
        #expect(reply.clusterID == prod.id)
        #expect(reply.alias == "prod")
        let audit = try #require(h.audit.records.first)
        #expect(audit.provider == .kubernetes)
        #expect(audit.owner == "prod")
        #expect(audit.repositories.isEmpty)
        #expect(audit.permissions.isEmpty)
        #expect(audit.host == nil)
        #expect(audit.tokenExpiresAt == tokenExpiry)
        let summary = try #require(await h.broker.snapshot().grants.first)
        #expect(summary.tokenExpiresAt == grantExpiry)
        #expect(summary.expiresAt == grantExpiry)
        let status = await h.broker.status(for: Self.claude)
        #expect(status.first?.tokenExpiresAt == grantExpiry)
        #expect(UnifiedLogAuditSink.message(for: audit).hasPrefix("kubernetes_token served:"))
        #expect(UnifiedLogAuditSink.message(for: audit).contains(audit.tokenFingerprint))
    }

    @Test func kubernetesRelayedRequestPutsHostInAuditNotTheKey() async throws {
        let relayID = UUID().uuidString
        let prod = Self.clusterRecord(Self.clusterA, alias: "prod")
        let h = BrokerHarness(clusters: { @Sendable in [prod] })
        let reply = try await h.kubernetes(host: relayID, relayName: "mini").get()
        #expect(reply.alias == "prod")
        #expect(h.authorizer.requests.first?.relayHost == "mini")
        #expect(h.authorizer.requests.first?.loginTitleOwner == "Kubernetes · prod")
        let audit = try #require(h.audit.records.first)
        #expect(audit.host == relayID)
        #expect(audit.relayName == "mini")
        #expect(audit.provider == .kubernetes)
        let localStatus = await h.broker.status(for: Self.claude)
        let relayStatus = await h.broker.status(for: Self.claude, host: relayID)
        #expect(localStatus.count == 1)
        #expect(relayStatus.count == 1)
        #expect(localStatus.first?.id == relayStatus.first?.id)
        #expect(localStatus.first?.host == relayID)
        let expected = GrantKey.make(
            for: Self.claude,
            subject: .kubernetes(clusterID: prod.id),
            tier: .login,
            host: relayID
        )
        #expect(expected.rendered == "kubernetes:\(prod.id.uuidString.lowercased())|tier:login")
        #expect(!expected.belongsToHost(relayID))
        #expect(expected.host == nil)
    }

    @Test func catalogListsKubernetesClustersWithoutSecrets() async throws {
        let prod = Self.clusterRecord(Self.clusterA, alias: "prod")
        let h = BrokerHarness(clusters: { @Sendable in [prod] })
        let handler = BrokerRequestHandler(broker: h.broker)
        let response = await handler.handle(AgentRequest(id: "c184", op: AgentOp.catalog, reason: "look"), from: Self.claudePeer)
        guard case .object(let result)? = response.result,
              case .array(let clusters)? = result["kubernetes"],
              case .object(let cluster)? = clusters.first
        else {
            Issue.record("unexpected \(response)")
            return
        }
        #expect(clusters.count == 1)
        #expect(Set(cluster.keys) == ["id", "alias", "server_host", "namespace", "service_account"])
        #expect(cluster["id"] == .string(prod.id.uuidString.lowercased()))
        #expect(cluster["alias"] == .string("prod"))
        #expect(cluster["server_host"] == .string("k8s.example:6443"))
        #expect(cluster["namespace"] == .string("agents"))
        #expect(cluster["service_account"] == .string("gate425"))
        let text = String(decoding: try AgentJSONCoding.encode(response.result!), as: UTF8.self)
        #expect(!text.contains("keychain"))
        #expect(!text.contains("ca_data"))
        #expect(!text.contains("token"))
        #expect(!text.contains(KubernetesFixtures.caPEM))
    }

    @Test func statusListsKubernetesProviderAndAlias() async throws {
        let prod = Self.clusterRecord(Self.clusterA, alias: "prod")
        let h = BrokerHarness(clusters: { @Sendable in [prod] })
        let handler = BrokerRequestHandler(broker: h.broker)
        _ = try await h.token(Self.claudePeer, repo: "gate425").get()
        _ = try await h.kubernetes().get()
        let response = await handler.handle(AgentRequest(id: "s184", op: AgentOp.status), from: Self.claudePeer)
        guard case .object(let result)? = response.result, case .array(let grants)? = result["grants"] else {
            Issue.record("unexpected \(response)")
            return
        }
        #expect(grants.count == 2)
        let providers = grants.compactMap { grant -> String? in
            guard case .object(let object) = grant else { return nil }
            return object["provider"]?.stringValue
        }
        #expect(Set(providers) == ["github", "kubernetes"])
        let kubernetes = try #require(grants.compactMap { grant -> [String: AgentJSON]? in
            guard case .object(let object) = grant, object["provider"] == .string("kubernetes") else { return nil }
            return object
        }.first)
        #expect(kubernetes["owner"] == .string("prod"))
        #expect(kubernetes["repositories"] == .array([]))
        #expect(kubernetes["permissions"] == .object([:]))
        #expect(kubernetes["token"] == nil)
    }

    /// The sheet shows the UserDefaults label. The blob keeps the fields written at import.
    /// A rewritten alias / host / namespace / SA must not receive a token, and the minter is never built.
    @Test func tamperedKubernetesBlobIsDeniedAndUntamperedIssues() async throws {
        let shown = Self.clusterRecord(Self.clusterB, alias: "staging")
        let tampered = BrokerHarness(clusters: { @Sendable in [shown] })
        tampered.kubernetesSecrets.pin(
            try FakeKubernetesSecretSource.credential(
                alias: "prod",
                server: "https://k8s.example:6443",
                namespace: shown.namespace,
                serviceAccount: shown.serviceAccount
            )
        )
        let denied = await tampered.kubernetes(cluster: shown.id.uuidString)
        #expect(denied.failure?.code == .denied)
        #expect(denied.failure?.message == "This Kubernetes cluster's record changed since it was imported. Re-import it in Gate425 Settings › Sources.")
        #expect(await tampered.broker.snapshot().grants.isEmpty)
        #expect(tampered.kubernetesMinters.all.isEmpty)
        #expect(tampered.kubernetesSecrets.loads == 1)
        let line = KubernetesImportMismatchLog.line(clusterID: shown.id)
        #expect(line == "kubernetes cluster \(shown.id.uuidString.lowercased()) record changed since import")
        #expect(!line.contains("prod"))
        #expect(!line.contains("staging"))
        #expect(!line.contains("k8s.example"))
        #expect(!line.contains("agents"))
        #expect(tampered.authorizer.requests.first?.kubernetesAlias == "staging")
        #expect(tampered.authorizer.requests.first?.loginTitleOwner == "Kubernetes · staging")

        let hostShown = Self.clusterRecord(Self.clusterA, alias: "prod")
        let hostTamper = BrokerHarness(clusters: { @Sendable in [hostShown] })
        hostTamper.kubernetesSecrets.pin(
            try FakeKubernetesSecretSource.credential(
                alias: "prod",
                server: "https://evil.example:6443",
                namespace: hostShown.namespace,
                serviceAccount: hostShown.serviceAccount
            )
        )
        let hostDenied = await hostTamper.kubernetes()
        #expect(hostDenied.failure?.code == .denied)
        #expect(hostTamper.kubernetesMinters.all.isEmpty)

        let nsShown = Self.clusterRecord(Self.clusterA, alias: "prod")
        let nsTamper = BrokerHarness(clusters: { @Sendable in [nsShown] })
        nsTamper.kubernetesSecrets.pin(
            try FakeKubernetesSecretSource.credential(
                alias: "prod",
                namespace: "other-ns",
                serviceAccount: nsShown.serviceAccount
            )
        )
        #expect((await nsTamper.kubernetes()).failure?.code == .denied)
        #expect(nsTamper.kubernetesMinters.all.isEmpty)

        let saShown = Self.clusterRecord(Self.clusterA, alias: "prod")
        let saTamper = BrokerHarness(clusters: { @Sendable in [saShown] })
        saTamper.kubernetesSecrets.pin(
            try FakeKubernetesSecretSource.credential(
                alias: "prod",
                namespace: saShown.namespace,
                serviceAccount: "other-sa"
            )
        )
        #expect((await saTamper.kubernetes()).failure?.code == .denied)
        #expect(saTamper.kubernetesMinters.all.isEmpty)

        let prod = Self.clusterRecord(Self.clusterA, alias: "prod")
        let untampered = BrokerHarness(clusters: { @Sendable in [prod] })
        let reply = try await untampered.kubernetes().get()
        #expect(reply.clusterID == prod.id)
        #expect(untampered.kubernetesMinters.all.count == 1)
        #expect(await untampered.broker.snapshot().grants.count == 1)
    }

    @Test func kubernetesGrantEndCallsEndGrantOnce() async throws {
        let ended = BrokerHarness(clusters: { @Sendable in [Self.clusterRecord(Self.clusterA)] })
        _ = try await ended.kubernetes().get()
        let id = try #require(await ended.broker.snapshot().grants.first?.id)
        await ended.broker.endGrant(id: id)
        try await eventually { ended.kubernetesMinters.endCallCount == 1 }
        #expect(ended.kubernetesMinters.endCallCount == 1)

        let all = BrokerHarness(clusters: { @Sendable in [Self.clusterRecord(Self.clusterA)] })
        _ = try await all.kubernetes().get()
        await all.broker.endAll()
        try await eventually { all.kubernetesMinters.endCallCount == 1 }
        #expect(all.kubernetesMinters.endCallCount == 1)
        #expect(await all.broker.snapshot().grants.isEmpty)

        let expired = BrokerHarness(clusters: { @Sendable in [Self.clusterRecord(Self.clusterA)] })
        _ = try await expired.kubernetes().get()
        expired.clock.advance(seconds: 4 * 3600)
        await expired.broker.endExpiredGrants()
        try await eventually { expired.kubernetesMinters.endCallCount == 1 }
        #expect(expired.kubernetesMinters.endCallCount == 1)
        #expect(await expired.broker.snapshot().grants.isEmpty)
    }

    @Test func kubernetesEndForClusterDeniesPendingSheet() async throws {
        let prod = Self.clusterRecord(Self.clusterA, alias: "prod")
        let h = BrokerHarness(script: .gated, clusters: { @Sendable in [prod] })
        let task = Task { await h.kubernetes() }
        try await eventually { h.authorizer.callCount == 1 }
        await h.broker.endGrants(forKubernetesCluster: prod.id)
        h.authorizer.release()
        let result = await task.value
        #expect(result.failure?.code == .denied)
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(h.kubernetesMinters.all.isEmpty)
    }

    @Test func kubernetesEndForClusterEndsLiveGrantAndNextNeedsSheet() async throws {
        let prod = Self.clusterRecord(Self.clusterA, alias: "prod")
        let h = BrokerHarness(clusters: { @Sendable in [prod] })
        _ = try await h.kubernetes().get()
        #expect(h.authorizer.callCount == 1)
        #expect(await h.broker.snapshot().grants.count == 1)
        await h.broker.endGrants(forKubernetesCluster: prod.id)
        try await eventually { h.kubernetesMinters.endCallCount == 1 }
        #expect(h.kubernetesMinters.endCallCount == 1)
        #expect(await h.broker.snapshot().grants.isEmpty)
        _ = try await h.kubernetes().get()
        #expect(h.authorizer.callCount == 2, "a following call needs a new sheet")
        #expect(await h.broker.snapshot().grants.count == 1)
    }

    @Test func kubernetesNamedClusterWithNothingImportedIsNotConfigured() async {
        let h = BrokerHarness(clusters: { @Sendable in [] })
        let result = await h.kubernetes(cluster: "prod")
        #expect(result.failure?.code == .notConfigured)
        #expect(result.failure?.message.contains("Settings › Sources") == true)
        #expect(h.authorizer.callCount == 0)
    }

    @Test func kubernetesMintFinishingAfterGrantEndReturnsFailureNoAudit() async throws {
        let prod = Self.clusterRecord(Self.clusterA, alias: "prod")
        let h = BrokerHarness(clusters: { @Sendable in [prod] })
        _ = try await h.kubernetes().get()
        #expect(h.audit.records.filter { $0.provider == .kubernetes }.count == 1)
        let gate = FakeGate()
        h.kubernetesMinters.setTokenGate(gate)
        let mint = Task { await h.kubernetes() }
        try await eventually { h.kubernetesMinters.all.contains { $0.isWaitingOnTokenGate } }
        let grantID = try #require(await h.broker.snapshot().grants.first?.id)
        await h.broker.endGrant(id: grantID)
        try await eventually { h.kubernetesMinters.endCallCount == 1 }
        gate.open()
        let result = await mint.value
        #expect(result.failure != nil)
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(h.audit.records.filter { $0.provider == .kubernetes }.count == 1)
    }

    private static func firstKubernetesGrantID(_ h: BrokerHarness) -> UUID {
        h.audit.records.first { $0.provider == .kubernetes }?.grantID ?? UUID()
    }

    static let clusterA = UUID(uuidString: "22222222-3333-4444-5555-666666666666")!
    static let clusterB = UUID(uuidString: "BBBBBBBB-CCCC-DDDD-EEEE-111111111100")!

    static func clusterRecord(
        _ id: UUID,
        alias: String = "prod",
        serverHost: String = "k8s.example:6443",
        namespace: String = "agents",
        serviceAccount: String = "gate425"
    ) -> KubernetesClusterRecord {
        KubernetesClusterRecord(
            id: id,
            alias: alias,
            serverHost: serverHost,
            namespace: namespace,
            serviceAccount: serviceAccount,
            keychainAccount: KubernetesClusterRecord.keychainAccount(for: id),
            importedAt: Date(timeIntervalSince1970: 1_800_000_000)
        )
    }

    /// Pre-existing: `githubToken` wrote the pre-await grant copy back and resurrected an ended grant.
    @Test func grantEndedDuringRecordServingAppStaysEnded() async throws {
        let h = BrokerHarness()
        _ = try await h.token(Self.claudePeer, repo: "gate425").get()
        let grantID = try #require(await h.broker.snapshot().grants.first?.id)
        #expect(await h.broker.snapshot().grants.first?.appID == nil)
        let broker = h.broker
        h.minters.setOnServingApp { @Sendable in
            await broker.endGrant(id: grantID)
        }
        let result = await h.token(Self.claudePeer, repo: "other")
        #expect(result.failure?.code == .denied)
        #expect(result.failure?.message == "The grant ended before the token was served.")
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(h.audit.records.count == 1)
    }

    private static func firstGrantID(_ h: BrokerHarness) -> UUID {
        h.audit.records.first { $0.provider == .infisical }?.grantID ?? UUID()
    }

    static let normalPermissionStrings: [String: String] = [
        "contents": "write",
        "pull_requests": "write",
        "issues": "write",
        "metadata": "read",
    ]

    static let identityA = UUID(uuidString: "11111111-2222-3333-4444-555555555555")!
    static let identityB = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-000000000099")!

    static func identityRecord(
        _ id: UUID,
        alias: String? = "prod",
        displayHost: String = "app.infisical.com"
    ) -> InfisicalIdentityRecord {
        InfisicalIdentityRecord(
            id: id,
            alias: alias,
            displayHost: displayHost,
            keychainAccount: InfisicalIdentityRecord.keychainAccount(for: id),
            importedAt: Date(timeIntervalSince1970: 1_800_000_000)
        )
    }

    static let request = AuthorizationRequest(
        id: UUID(),
        clientProduct: "claude",
        clientName: "Claude Code",
        processChain: "/x/claude",
        agentPID: 1,
        owner: "acme",
        repositories: ["*"],
        permissions: ["contents": "write"],
        ttlHours: 4,
        unverifiedReason: nil
    )

    static let policy = PolicyLoader.load(data: Data("""
    {
      "version": 2,
      "grant": { "default_ttl_hours": 4, "max_ttl_hours": 24, "elevation_ttl_hours": 1, "max_r2_ttl_minutes": 720 },
      "normal": {
        "contents": "write",
        "pull_requests": "write",
        "issues": "write",
        "metadata": "read"
      }
    }
    """.utf8))

    static func sampleApps() -> [GitHubAppRecord] {
        let workID = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-000000000001")!
        let personalID = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-000000000002")!
        return [
            GitHubAppRecord(
                id: workID,
                appID: "11111",
                alias: "work",
                atRestMode: .biometric,
                keychainAccount: GitHubAppRecord.keychainAccount(for: workID)
            ),
            GitHubAppRecord(
                id: personalID,
                appID: "22222",
                alias: "personal",
                atRestMode: .biometric,
                keychainAccount: GitHubAppRecord.keychainAccount(for: personalID)
            ),
        ]
    }
}

// MARK: - BrokerHarness

/// Mutable box so a catalog call can see a Settings change without rebuilding the broker.
final class MutableBox<Value>: @unchecked Sendable {
    var value: Value
    init(_ value: Value) { self.value = value }
}

/// One slot a test fills from inside an authorizer callback.
final class Once<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value?
    func set(_ value: Value) { lock.withLock { stored = value } }
    var value: Value? { lock.withLock { stored } }
}

/// Shared broker test harness (and BrokerTests).
struct BrokerHarness {
    let clock = FakeClock()
    let authorizer: FakeAuthorizer
    let keys = FakeKeySource()
    let minters: FakeMinterFactory
    let infisicalSecrets: FakeInfisicalSecretSource
    let infisicalMinters: FakeInfisicalMinterFactory
    let kubernetesSecrets: FakeKubernetesSecretSource
    let kubernetesMinters: FakeKubernetesMinterFactory
    let r2Secrets: FakeR2SecretSource
    let r2Minters: FakeR2MinterFactory
    let audit = FakeAuditSink()
    let broker: Broker

    init(
        script: FakeAuthorizer.Script = .verify,
        policy: PolicyDocument = BrokerTests.policy,
        ttlRange: GrantTTLRange = .standard,
        ttlRangeProvider: (@Sendable () -> GrantTTLRange)? = nil,
        listApps: @escaping @Sendable () -> [GitHubAppRecord] = { [] },
        identities: @escaping @Sendable () -> [InfisicalIdentityRecord] = { [] },
        infisicalConfigured: Bool = true,
        infisicalSource: (any InfisicalSecretSource)? = nil,
        infisicalAPI: InfisicalAPIClient? = nil,
        clusters: @escaping @Sendable () -> [KubernetesClusterRecord] = { [] },
        kubernetesConfigured: Bool = true,
        kubernetesSource: (any KubernetesSecretSource)? = nil,
        profiles: @escaping @Sendable () -> [R2ProfileRecord] = { [] },
        r2Configured: Bool = true,
        r2Source: (any R2SecretSource)? = nil,
        r2Minutes: @escaping @Sendable () -> Int = { R2CredentialMinutes.defaultMinutes },
        r2Seconds: (@Sendable () -> Int)? = nil,
        kvSources: @escaping @Sendable () -> [KVSourceRecord] = { [] },
        kvSecrets: (any KVSecretSource)? = nil,
        approvalTimeout: TimeInterval = 10,
        historyRefusals: (any HistoryRefusalSink)? = nil,
        extraAuditSinks: [any AuditSink] = [],
        highRiskSources: HighRiskSourceStore = HighRiskSourceStore(),
        highRiskSeconds: @escaping @Sendable () -> Int = { HighRiskGrantDuration.defaultSeconds },
        protection: @escaping @Sendable () -> ApprovalProtection = {
            ApprovalProtection(biometry: true, passwordApproval: false)
        }
    ) {
        let authorizer = FakeAuthorizer(script)
        let minters = FakeMinterFactory(clock: clock)
        let infisicalSecrets = FakeInfisicalSecretSource()
        let infisicalMinters = FakeInfisicalMinterFactory(clock: clock)
        let kubernetesSecrets = FakeKubernetesSecretSource()
        let kubernetesMinters = FakeKubernetesMinterFactory(clock: clock)
        let r2Secrets = FakeR2SecretSource()
        let r2Minters = FakeR2MinterFactory(clock: clock)
        self.authorizer = authorizer
        self.minters = minters
        self.infisicalSecrets = infisicalSecrets
        self.infisicalMinters = infisicalMinters
        self.kubernetesSecrets = kubernetesSecrets
        self.kubernetesMinters = kubernetesMinters
        self.r2Secrets = r2Secrets
        self.r2Minters = r2Minters
        // Closures are typed before the call. A ternary of an untyped closure inside Broker's
        // initializer makes the Swift 6 type checker give up ("failed to produce diagnostic").
        let githubFactory: Broker.MinterFactory = { factor in minters.make(factor) }
        let range: @Sendable () -> GrantTTLRange = ttlRangeProvider ?? { ttlRange }
        let secrets: (any InfisicalSecretSource)? = infisicalConfigured ? (infisicalSource ?? infisicalSecrets) : nil
        let infisicalFactory: Broker.InfisicalMinterFactory?
        if infisicalConfigured {
            infisicalFactory = { credential in infisicalMinters.make(credential) }
        } else {
            infisicalFactory = nil
        }
        let k8sSecrets: (any KubernetesSecretSource)? = kubernetesConfigured ? (kubernetesSource ?? kubernetesSecrets) : nil
        let kubernetesFactory: Broker.KubernetesMinterFactory?
        if kubernetesConfigured {
            kubernetesFactory = { credential, recordID, grantEndsAt in
                kubernetesMinters.make(credential, recordID: recordID, grantEndsAt: grantEndsAt)
            }
        } else {
            kubernetesFactory = nil
        }
        let r2SecretSource: (any R2SecretSource)? = r2Configured ? (r2Source ?? r2Secrets) : nil
        let r2Factory: Broker.R2MinterFactory?
        if r2Configured {
            r2Factory = { credential, grantEndsAt in
                r2Minters.make(credential, grantEndsAt: grantEndsAt)
            }
        } else {
            r2Factory = nil
        }
        let auditSink: any AuditSink
        if extraAuditSinks.isEmpty {
            auditSink = audit
        } else {
            auditSink = FanoutAuditSink(sinks: [audit] + extraAuditSinks)
        }
        self.broker = Broker(
            policy: policy,
            authorizer: authorizer,
            keySource: keys,
            makeMinter: githubFactory,
            audit: auditSink,
            clock: clock,
            ttlRange: range,
            listApps: listApps,
            infisicalIdentities: identities,
            infisicalSecrets: secrets,
            makeInfisicalMinter: infisicalFactory,
            infisicalAPI: infisicalAPI,
            kubernetesClusters: clusters,
            kubernetesSecrets: k8sSecrets,
            makeKubernetesMinter: kubernetesFactory,
            r2Profiles: profiles,
            r2Secrets: r2SecretSource,
            makeR2Minter: r2Factory,
            r2Minutes: r2Minutes,
            r2Seconds: r2Seconds,
            kvSources: kvSources,
            kvSecrets: kvSecrets,
            approvalTimeout: approvalTimeout,
            historyRefusals: historyRefusals,
            highRiskSources: highRiskSources,
            highRiskSeconds: highRiskSeconds,
            protection: protection
        )
    }

    func token(
        _ peer: AgentPeer,
        owner: String = "acme",
        repo: String? = nil,
        repos: [String]? = nil,
        permissions: [String: String]? = nil,
        ttlHours: Int? = nil,
        ttlSeconds: Int? = nil,
        app: String? = nil,
        minRemainingMinutes: Int? = nil,
        reason: String? = "test"
    ) async -> Result<GitHubTokenReply, BrokerFailure> {
        let arguments = ValidatedGitHubTokenArguments(
            owner: owner,
            repo: repo,
            repos: repos,
            permissions: permissions?.compactMapValues(PolicyPermissionLevel.init(rawValue:)),
            ttlHours: ttlHours,
            ttlSeconds: ttlSeconds,
            app: app,
            minRemainingMinutes: minRemainingMinutes
        )
        return await broker.githubToken(arguments, reason: reason, peer: peer)
    }

    func code(
        _ peer: AgentPeer,
        owner: String = "acme",
        repo: String? = nil,
        repos: [String]? = nil,
        permissions: [String: String]? = nil,
        app: String? = nil
    ) async -> AgentErrorCode? {
        await token(peer, owner: owner, repo: repo, repos: repos, permissions: permissions, app: app).failure?.code
    }

    func infisical(
        _ peer: AgentPeer = BrokerTests.claudePeer,
        identity: String? = nil,
        ttlHours: Int? = nil,
        ttlSeconds: Int? = nil,
        reason: String? = "read secrets",
        host: String? = nil,
        relayName: String? = nil
    ) async -> Result<InfisicalTokenReply, BrokerFailure> {
        let arguments = ValidatedInfisicalTokenArguments(
            identity: identity,
            ttlSeconds: ttlSeconds ?? ttlHours.map { $0 * 3_600 }
        )
        return await broker.infisicalToken(
            arguments,
            reason: reason,
            peer: peer,
            host: host,
            relayName: relayName
        )
    }

    func kubernetes(
        _ peer: AgentPeer = BrokerTests.claudePeer,
        cluster: String? = nil,
        ttlHours: Int? = nil,
        expirationSeconds: Int? = nil,
        reason: String? = "run agents",
        host: String? = nil,
        relayName: String? = nil
    ) async -> Result<KubernetesTokenReply, BrokerFailure> {
        let arguments = ValidatedKubernetesTokenArguments(
            cluster: cluster,
            ttlSeconds: ttlHours.map { $0 * 3_600 },
            expirationSeconds: expirationSeconds
        )
        return await broker.kubernetesToken(
            arguments,
            reason: reason,
            peer: peer,
            host: host,
            relayName: relayName
        )
    }

    func awsCredential(
        _ peer: AgentPeer = BrokerTests.claudePeer,
        profile: String? = nil,
        uid: String? = nil,
        reason: String? = "terragrunt",
        host: String? = nil,
        relayName: String? = nil
    ) async -> Result<AwsCredentialReply, BrokerFailure> {
        let arguments = ValidatedAwsCredentialArguments(profile: profile, uid: uid)
        return await broker.awsCredential(
            arguments,
            reason: reason,
            peer: peer,
            host: host,
            relayName: relayName
        )
    }
}

/// Polls `condition` for up to two seconds.
func eventually(_ condition: @Sendable () async -> Bool) async throws {
    for _ in 0..<200 {
        if await condition() { return }
        try await Task.sleep(for: .milliseconds(10))
    }
    Issue.record("condition not met within 2 s")
}

private extension Result {
    var failure: Failure? {
        if case .failure(let failure) = self { return failure }
        return nil
    }
}

private extension AuthorizationOutcome {
    var isUnavailable: Bool {
        if case .unavailable = self { return true }
        return false
    }

    var isDenied: Bool {
        if case .denied = self { return true }
        return false
    }
}

private extension AgentJSON {
    var stringValue: String? {
        if case .string(let value) = self { return value }
        return nil
    }
}

// MARK: - Fakes

final class FakeClock: GitHubClock, @unchecked Sendable {
    let start = Date(timeIntervalSince1970: 1_800_000_000)
    private let lock = NSLock()
    private var offset: TimeInterval = 0

    func now() -> Date { lock.withLock { start.addingTimeInterval(offset) } }

    func advance(seconds: TimeInterval) {
        lock.withLock { offset += seconds }
    }
}

/// A gate a task waits at until opened; a cancelled waiter returns `false`.
final class FakeGate: @unchecked Sendable {
    private let lock = NSLock()
    private var opened = false
    private var waiters: [CheckedContinuation<Bool, Never>] = []

    func wait() async -> Bool {
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
                let immediate: Bool? = lock.withLock {
                    if opened { return true }
                    if Task.isCancelled { return false }
                    waiters.append(continuation)
                    return nil
                }
                if let immediate { continuation.resume(returning: immediate) }
            }
        } onCancel: {
            let pending = lock.withLock { () -> [CheckedContinuation<Bool, Never>] in
                defer { waiters.removeAll() }
                return waiters
            }
            pending.forEach { $0.resume(returning: false) }
        }
    }

    func open() {
        let pending = lock.withLock { () -> [CheckedContinuation<Bool, Never>] in
            opened = true
            defer { waiters.removeAll() }
            return waiters
        }
        pending.forEach { $0.resume(returning: true) }
    }
}

final class FakeAuthorizer: Authorizer, @unchecked Sendable {
    /// One step of a `.steps` script. Named apart from `Script` so `.verify` in a step list
    /// is not ambiguous with `Script.verify`.
    enum Step {
        case verify, deny, unavailable, timeout, hang
    }

    enum Script {
        case verify, deny, unavailable, timeout
        /// Never answers; returns `denied` when cancelled.
        case hang
        /// Verifies once `release()` is called.
        case gated
        /// Each call consumes the next step. A call past the end is denied.
        case steps([Step])
    }

    private let script: Script
    private let gate = FakeGate()
    private let lock = NSLock()
    private var seen: [AuthorizationRequest] = []
    private var authorizations: [VaultAuthorization] = []
    private var cancelled = 0
    private var inFlight = 0
    private var peakInFlight = 0

    /// Fired on the first `authorize` call, before it waits. Tests use it to start a second
    /// request while this one is still in flight.
    var onFirstAuthorize: (@Sendable () -> Void)?

    init(_ script: Script) {
        self.script = script
    }

    var callCount: Int { lock.withLock { seen.count } }
    var requests: [AuthorizationRequest] { lock.withLock { seen } }
    var issued: [VaultAuthorization] { lock.withLock { authorizations } }
    var cancellations: Int { lock.withLock { cancelled } }
    var maxInFlight: Int { lock.withLock { peakInFlight } }

    func release() { gate.open() }

    func authorize(_ request: AuthorizationRequest) async -> AuthorizationOutcome {
        let action: Script = lock.withLock {
            seen.append(request)
            inFlight += 1
            peakInFlight = max(peakInFlight, inFlight)
            guard case .steps(let steps) = script else { return script }
            let index = seen.count - 1
            guard index < steps.count else { return .deny }
            switch steps[index] {
            case .verify: return .verify
            case .deny: return .deny
            case .unavailable: return .unavailable
            case .timeout: return .timeout
            case .hang: return .hang
            }
        }
        let hook: (@Sendable () -> Void)? = lock.withLock {
            let hook = onFirstAuthorize
            onFirstAuthorize = nil
            return hook
        }
        hook?()
        defer { lock.withLock { inFlight -= 1 } }
        switch action {
        case .verify:
            return verified(request)
        case .deny:
            return .denied
        case .unavailable:
            return .unavailable
        case .timeout:
            return .timeout
        case .hang:
            _ = await FakeGate().wait()
            lock.withLock { cancelled += 1 }
            return .denied
        case .gated:
            guard await gate.wait() else {
                lock.withLock { cancelled += 1 }
                return .denied
            }
            return verified(request)
        case .steps:
            return .denied
        }
    }

    private func verified(_ request: AuthorizationRequest) -> AuthorizationOutcome {
        // As `LocalBiometryAuthorizer` does: the unlock carries the factor the request asked for, and
        // a request no factor can approve is unavailable.
        guard let factor = request.factor else { return .unavailable }
        let authorization = VaultAuthorization(context: LAContext(), factor: factor)
        lock.withLock { authorizations.append(authorization) }
        return .verified(authorization)
    }
}

actor FakeKeySource: BrokerKeySource {
    private(set) var configured = true
    private(set) var loaded = false
    private(set) var loads = 0
    private(set) var drops = 0
    /// Incremented when a load blocks on `loadGate`, before the wait. A test holds the key queue here.
    private(set) var loadWaits = 0
    private var loadError: VaultError?
    private var loadGate: FakeGate?
    private var factor: VaultAtRestMode? = .biometric
    /// The factor of every authorization a load consumed.
    private(set) var loadFactors: [VaultAtRestMode] = []

    func setFactor(_ value: VaultAtRestMode?) { factor = value }
    /// Counted on entry; a test holds a request here, before it reaches the grant map.
    private(set) var factorAsks = 0
    private var factorGate: FakeGate?
    func setFactorGate(_ gate: FakeGate) { factorGate = gate }
    func approvalFactor(appID: String?) async -> VaultAtRestMode? {
        factorAsks += 1
        if let factorGate { _ = await factorGate.wait() }
        return factor
    }

    func setConfigured(_ value: Bool) { configured = value }
    func setLoadError(_ error: VaultError?) { loadError = error }
    func setLoadGate(_ gate: FakeGate) { loadGate = gate }

    func isConfigured() -> Bool { configured }
    var isKeyLoaded: Bool { loaded }

    func load(authorization: VaultAuthorization) async throws {
        defer { authorization.invalidate() }
        #expect(!authorization.isInvalidated, "the broker handed the vault a spent authorization")
        if let loadGate {
            loadWaits += 1
            let opened = await loadGate.wait()
            guard opened else { throw VaultError.cancelled }
        }
        if let loadError { throw loadError }
        loads += 1
        loadFactors.append(authorization.factor)
        loaded = true
    }

    func drop() {
        drops += 1
        loaded = false
    }
}

final class FakeMinter: GitHubTokenMinting, @unchecked Sendable {
    struct Call: Equatable {
        let owner: String
        let repositories: [String]?
        let permissions: [String: String]?
        let preferredApp: GitHubAppRecord.ID?
        let preferredAppLabel: String?
    }

    private let factory: FakeMinterFactory
    private let lock = NSLock()
    private var cache: [String: GitHubInstallationToken] = [:]
    private var serving: [String: GitHubAppRecord.ID] = [:]
    private var log: [Call] = []
    private var listLog: [Call] = []
    private var clearCount = 0
    private var revoked: [String] = []

    init(factory: FakeMinterFactory) {
        self.factory = factory
    }

    var calls: [Call] { lock.withLock { log } }
    var listCalls: [Call] { lock.withLock { listLog } }
    var clears: Int { lock.withLock { clearCount } }
    /// Token strings `revokeInstallationTokens` was asked to revoke.
    var revokedTokens: [String] { lock.withLock { revoked } }

    func installationToken(
        owner: String,
        repositories: [String]?,
        permissions: [String: String]?,
        preferredApp: GitHubAppRecord.ID?,
        preferredAppLabel: String?,
        minRemainingMinutes: Int?
    ) async throws -> GitHubInstallationToken {
        let servingApp = preferredApp ?? factory.automaticallyServingApp
        lock.withLock {
            log.append(Call(
                owner: owner,
                repositories: repositories,
                permissions: permissions,
                preferredApp: preferredApp,
                preferredAppLabel: preferredAppLabel
            ))
            if let servingApp {
                serving[owner] = servingApp
            }
        }
        if let error = factory.errorFor(preferredApp: preferredApp) { throw error }
        if let error = factory.error { throw error }
        let key = "\(owner)|\(repositories ?? [])|\((permissions ?? [:]).sorted { $0.key < $1.key })|\(preferredApp?.uuidString ?? "-")"
        return lock.withLock {
            if let hit = cache[key] {
                if hit.hasMinimumRemainingLifetime(minutes: minRemainingMinutes, at: factory.clock.now()) {
                    var reused = hit
                    reused.cached = true
                    return reused
                }
            }
            let token = GitHubInstallationToken(
                token: "ghs_fake_\(factory.nextSerial())",
                expiresAt: factory.clock.now().addingTimeInterval(3600),
                permissions: permissions ?? [:],
                repositories: repositories ?? []
            )
            cache[key] = token
            return token
        }
    }

    func listAccessibleRepositories(
        owner: String,
        repositories: [String]?,
        permissions: [String: String]?,
        preferredApp: GitHubAppRecord.ID?,
        preferredAppLabel: String?,
        limit: Int
    ) async throws -> InstallationRepositoriesResult {
        lock.withLock {
            listLog.append(Call(
                owner: owner,
                repositories: repositories,
                permissions: permissions,
                preferredApp: preferredApp,
                preferredAppLabel: preferredAppLabel
            ))
        }
        let minted = try await installationToken(
            owner: owner,
            repositories: repositories,
            permissions: permissions,
            preferredApp: preferredApp,
            preferredAppLabel: preferredAppLabel,
            minRemainingMinutes: nil
        )
        let allNames = factory.listRepositoryNames()
        let capped = Array(allNames.prefix(limit))
        return InstallationRepositoriesResult(
            names: capped,
            truncated: allNames.count > limit,
            tokenExpiresAt: minted.expiresAt,
            tokenFingerprint: TokenFingerprint.of(minted.token),
            cached: minted.cached,
            mintedRepositories: minted.repositories,
            mintedPermissions: minted.permissions
        )
    }

    func servingApp(for owner: String) async -> GitHubAppRecord.ID? {
        if let hook = factory.servingAppHook() {
            await hook()
        }
        return lock.withLock { serving[owner] }
    }

    func drainEndedGrant() async -> [String] {
        if let hook = factory.drainHook() {
            await hook()
        }
        return lock.withLock {
            clearCount += 1
            let live = cache.values.map(\.token)
            cache.removeAll()
            serving.removeAll()
            return live
        }
    }

    func revokeInstallationTokens(_ tokens: [String]) async {
        lock.withLock { revoked += tokens }
    }
}

final class FakeMinterFactory: @unchecked Sendable {
    let clock: FakeClock
    private let lock = NSLock()
    private var minters: [FakeMinter] = []
    private var serial = 0
    private var factorsMade: [VaultAtRestMode] = []
    private var failure: (any Error)?
    private var failureByApp: [GitHubAppRecord.ID: any Error] = [:]
    /// Names returned by `listAccessibleRepositories`. Default two repos.
    private var repositoryNames: [String] = ["gate425", "tools"]
    /// Runs at the start of `servingApp`, while the broker is suspended in `recordServingApp`.
    private var onServingApp: (@Sendable () async -> Void)?
    private var automaticApp: GitHubAppRecord.ID?
    /// Runs at the start of `drainEndedGrant`, while the broker is suspended in it.
    private var onDrain: (@Sendable () async -> Void)?

    func setOnDrain(_ hook: (@Sendable () async -> Void)?) {
        lock.withLock { onDrain = hook }
    }

    func drainHook() -> (@Sendable () async -> Void)? {
        lock.withLock { onDrain }
    }

    var automaticallyServingApp: GitHubAppRecord.ID? { lock.withLock { automaticApp } }

    func setAutomaticallyServingApp(_ id: GitHubAppRecord.ID) {
        lock.withLock { automaticApp = id }
    }

    init(clock: FakeClock) {
        self.clock = clock
    }

    var all: [FakeMinter] { lock.withLock { minters } }
    var error: (any Error)? { lock.withLock { failure } }

    func setError(_ error: any Error) { lock.withLock { failure = error } }

    func setListRepositoryNames(_ names: [String]) {
        lock.withLock { repositoryNames = names }
    }

    func listRepositoryNames() -> [String] {
        lock.withLock { repositoryNames }
    }

    func setOnServingApp(_ hook: (@Sendable () async -> Void)?) {
        lock.withLock { onServingApp = hook }
    }

    func servingAppHook() -> (@Sendable () async -> Void)? {
        lock.withLock { onServingApp }
    }

    func setError(_ error: any Error, for preferredApp: GitHubAppRecord.ID) {
        lock.withLock { failureByApp[preferredApp] = error }
    }

    func errorFor(preferredApp: GitHubAppRecord.ID?) -> (any Error)? {
        guard let preferredApp else { return nil }
        return lock.withLock { failureByApp[preferredApp] }
    }

    func nextSerial() -> Int {
        lock.withLock {
            serial += 1
            return serial
        }
    }

    /// The factor each minter was built for, in order.
    var factors: [VaultAtRestMode] { lock.withLock { factorsMade } }

    func make(_ factor: VaultAtRestMode = .biometric) -> any GitHubTokenMinting {
        let minter = FakeMinter(factory: self)
        lock.withLock {
            minters.append(minter)
            factorsMade.append(factor)
        }
        return minter
    }
}

final class FakeAuditSink: AuditSink, @unchecked Sendable {
    private let lock = NSLock()
    private var log: [AuditRecord] = []
    private var groupLog: [SourceGroupGrantAuditEvent] = []

    var records: [AuditRecord] { lock.withLock { log } }
    var sourceGroupGrants: [SourceGroupGrantAuditEvent] { lock.withLock { groupLog } }

    func record(_ record: AuditRecord) {
        lock.withLock { log.append(record) }
    }

    func recordSourceGroupGrant(_ event: SourceGroupGrantAuditEvent) {
        lock.withLock { groupLog.append(event) }
    }
}

/// Display-only identities never hit this. Records loads. By default the blob matches the record
/// passed in (untampered import). `pin` returns an import-time blob instead, so a test can show
/// a UserDefaults alias the owner did not import.
final class FakeInfisicalSecretSource: InfisicalSecretSource, @unchecked Sendable {
    private let lock = NSLock()
    private(set) var loads = 0
    var loadError: (any Error)?
    private var pinnedCredential: InfisicalCredential?
    /// Production `KeychainInfisicalSecretSource.load` does not invalidate. The broker's `defer`
    /// does. Tests that check that path set this false; the default keeps the old fake behaviour.
    private var invalidateOnLoad = true

    func store(_ credential: InfisicalCredential, for record: InfisicalIdentityRecord, authorization: VaultAuthorization?) throws {}

    func pin(_ credential: InfisicalCredential) {
        lock.withLock { pinnedCredential = credential }
    }

    func setInvalidateOnLoad(_ value: Bool) {
        lock.withLock { invalidateOnLoad = value }
    }

    func load(for record: InfisicalIdentityRecord, authorization: VaultAuthorization) throws -> InfisicalCredential {
        let (invalidate, pinned, error) = lock.withLock { () -> (Bool, InfisicalCredential?, (any Error)?) in
            loads += 1
            return (invalidateOnLoad, pinnedCredential, loadError)
        }
        defer {
            if invalidate { authorization.invalidate() }
        }
        #expect(!authorization.isInvalidated, "the broker handed the secret source a spent authorization")
        if let error { throw error }
        if let pinned { return pinned }
        return try Self.credential(alias: record.alias, displayHost: record.displayHost)
    }

    func remove(for record: InfisicalIdentityRecord) throws {}

    static func credential(
        alias: String? = nil,
        displayHost: String = "https://app.infisical.com"
    ) throws -> InfisicalCredential {
        let url = try #require(URL(string: displayHost))
        var secret = Data("client-secret-value".utf8)
        return try InfisicalCredential(
            host: InfisicalHost(url: url),
            clientId: "client-id",
            clientSecret: SecretBytes.consuming(&secret),
            organizationSlug: "acme",
            alias: alias
        )
    }
}

final class FakeInfisicalMinter: InfisicalGrantMinting, @unchecked Sendable {
    private let factory: FakeInfisicalMinterFactory
    private let lock = NSLock()
    private var tokenCallCount = 0
    private var endCallCount = 0
    let apiHost: InfisicalHost
    let allowedSecrets: Set<InfisicalSecretLocation>?

    init(factory: FakeInfisicalMinterFactory, credential: InfisicalCredential) {
        self.factory = factory
        self.apiHost = credential.host
        self.allowedSecrets = credential.allowedSecrets.map { Set($0) }
    }

    var endCalls: Int { lock.withLock { endCallCount } }

    func token() async throws -> InfisicalAccessToken {
        lock.withLock { tokenCallCount += 1 }
        if let error = factory.error { throw error }
        let now = factory.clock.now()
        return InfisicalAccessToken(
            token: "st.fake_\(factory.nextSerial())",
            expiresAt: now.addingTimeInterval(factory.tokenLifetime),
            issuedAt: now
        )
    }

    func endGrant() async {
        lock.withLock { endCallCount += 1 }
    }

}

final class FakeInfisicalMinterFactory: @unchecked Sendable {
    let clock: FakeClock
    private let lock = NSLock()
    private var minters: [FakeInfisicalMinter] = []
    private var serial = 0
    private var failure: (any Error)?
    private var lifetime: TimeInterval = 3600

    init(clock: FakeClock) {
        self.clock = clock
    }

    var all: [FakeInfisicalMinter] { lock.withLock { minters } }
    var issuedCount: Int { lock.withLock { serial } }
    var error: (any Error)? { lock.withLock { failure } }
    var tokenLifetime: TimeInterval { lock.withLock { lifetime } }
    var endCallCount: Int { all.reduce(0) { $0 + $1.endCalls } }

    func setError(_ error: any Error) { lock.withLock { failure = error } }

    func setTokenLifetime(_ seconds: TimeInterval) { lock.withLock { lifetime = seconds } }

    func nextSerial() -> Int {
        lock.withLock {
            serial += 1
            return serial
        }
    }

    func make(_ credential: InfisicalCredential) -> any InfisicalGrantMinting {
        let minter = FakeInfisicalMinter(factory: self, credential: credential)
        lock.withLock { minters.append(minter) }
        return minter
    }
}

final class FakeKubernetesSecretSource: KubernetesSecretSource, @unchecked Sendable {
    private let lock = NSLock()
    private(set) var loads = 0
    var loadError: (any Error)?
    private var pinnedCredential: KubernetesCredential?
    private var invalidateOnLoad = true

    func store(_ credential: KubernetesCredential, for record: KubernetesClusterRecord, authorization: VaultAuthorization?) throws {}

    func pin(_ credential: KubernetesCredential) {
        lock.withLock { pinnedCredential = credential }
    }

    func setInvalidateOnLoad(_ value: Bool) {
        lock.withLock { invalidateOnLoad = value }
    }

    func load(for record: KubernetesClusterRecord, authorization: VaultAuthorization) throws -> KubernetesCredential {
        let (invalidate, pinned, error) = lock.withLock { () -> (Bool, KubernetesCredential?, (any Error)?) in
            loads += 1
            return (invalidateOnLoad, pinnedCredential, loadError)
        }
        defer {
            if invalidate { authorization.invalidate() }
        }
        #expect(!authorization.isInvalidated, "the broker handed the secret source a spent authorization")
        if let error { throw error }
        if let pinned { return pinned }
        return try Self.credential(
            alias: record.alias,
            server: "https://\(record.serverHost)",
            namespace: record.namespace,
            serviceAccount: record.serviceAccount
        )
    }

    func remove(for record: KubernetesClusterRecord) throws {}

    static func credential(
        alias: String = "prod",
        server: String = "https://k8s.example:6443",
        namespace: String = "agents",
        serviceAccount: String = "gate425",
        token: String = "eyJfake.kubernetes.master.FIXEDTOKEN"
    ) throws -> KubernetesCredential {
        try KubernetesCredential(
            server: KubernetesHost.parse(server),
            caPEM: KubernetesFixtures.pemData(KubernetesFixtures.caPEM),
            namespace: namespace,
            serviceAccount: serviceAccount,
            alias: alias,
            master: .bearer(KubernetesFixtures.secret(token))
        )
    }
}

final class FakeKubernetesMinter: KubernetesGrantMinting, @unchecked Sendable {
    private let factory: FakeKubernetesMinterFactory
    private let lock = NSLock()
    private var tokenCallCount = 0
    private var endCallCount = 0
    private var waitingOnTokenGate = false

    init(factory: FakeKubernetesMinterFactory) {
        self.factory = factory
    }

    var endCalls: Int { lock.withLock { endCallCount } }
    var tokenCalls: Int { lock.withLock { tokenCallCount } }
    var isWaitingOnTokenGate: Bool { lock.withLock { waitingOnTokenGate } }

    func token(expirationSeconds: Int?, grantEndsAt: Date) async throws -> KubernetesAccessToken {
        _ = expirationSeconds
        _ = grantEndsAt
        lock.withLock { tokenCallCount += 1 }
        if let gate = factory.tokenGate {
            lock.withLock { waitingOnTokenGate = true }
            defer { lock.withLock { waitingOnTokenGate = false } }
            _ = await gate.wait()
        }
        if let error = factory.error { throw error }
        let now = factory.clock.now()
        return KubernetesAccessToken(
            token: "eyJfake.kubernetes.sa.\(factory.nextSerial())",
            expiresAt: now.addingTimeInterval(factory.tokenLifetime),
            issuedAt: now
        )
    }

    func endGrant() async {
        lock.withLock { endCallCount += 1 }
    }
}

final class FakeKubernetesMinterFactory: @unchecked Sendable {
    let clock: FakeClock
    private let lock = NSLock()
    private var minters: [FakeKubernetesMinter] = []
    private var serial = 0
    private var failure: (any Error)?
    private var lifetime: TimeInterval = 3600
    private var gatedToken: FakeGate?

    init(clock: FakeClock) {
        self.clock = clock
    }

    var all: [FakeKubernetesMinter] { lock.withLock { minters } }
    var error: (any Error)? { lock.withLock { failure } }
    var tokenLifetime: TimeInterval { lock.withLock { lifetime } }
    var tokenGate: FakeGate? { lock.withLock { gatedToken } }
    var endCallCount: Int { all.reduce(0) { $0 + $1.endCalls } }

    func setError(_ error: any Error) { lock.withLock { failure = error } }

    func setTokenLifetime(_ seconds: TimeInterval) { lock.withLock { lifetime = seconds } }

    func setTokenGate(_ gate: FakeGate?) { lock.withLock { gatedToken = gate } }

    func nextSerial() -> Int {
        lock.withLock {
            serial += 1
            return serial
        }
    }

    func make(
        _ credential: KubernetesCredential,
        recordID: UUID,
        grantEndsAt: Date
    ) -> any KubernetesGrantMinting {
        _ = credential
        _ = recordID
        _ = grantEndsAt
        let minter = FakeKubernetesMinter(factory: self)
        lock.withLock { minters.append(minter) }
        return minter
    }
}

final class FakeR2SecretSource: R2SecretSource, @unchecked Sendable {
    private let lock = NSLock()
    private(set) var loads = 0
    var loadError: (any Error)?
    private var pinnedCredential: R2Credential?
    private var invalidateOnLoad = true

    func store(_ credential: R2Credential, for record: R2ProfileRecord, authorization: VaultAuthorization?) throws {}

    func pin(_ credential: R2Credential) {
        lock.withLock { pinnedCredential = credential }
    }

    func setInvalidateOnLoad(_ value: Bool) {
        lock.withLock { invalidateOnLoad = value }
    }

    func load(for record: R2ProfileRecord, authorization: VaultAuthorization) throws -> R2Credential {
        let (invalidate, pinned, error) = lock.withLock { () -> (Bool, R2Credential?, (any Error)?) in
            loads += 1
            return (invalidateOnLoad, pinnedCredential, loadError)
        }
        defer {
            if invalidate { authorization.invalidate() }
        }
        #expect(!authorization.isInvalidated, "the broker handed the secret source a spent authorization")
        if let error { throw error }
        if let pinned { return pinned }
        return try Self.credential(
            accessKeyId: "AKIAFIXTURE",
            secret: "fixture-parent-secret",
            alias: record.alias
        )
    }

    func remove(for record: R2ProfileRecord) throws {}

    static func credential(
        accessKeyId: String = "AKIAFIXTURE",
        secret: String = "fixture-parent-secret",
        alias: String = "tg_pets_v2"
    ) throws -> R2Credential {
        try R2Credential(
            accessKeyId: accessKeyId,
            secretAccessKey: R2Fixture.secret(secret),
            alias: alias
        )
    }
}

final class FakeR2Minter: R2GrantMinting, @unchecked Sendable {
    private let factory: FakeR2MinterFactory
    private let lock = NSLock()
    private var cached: R2TemporaryCredential?
    private var endCallCount = 0
    private var ended = false

    init(factory: FakeR2MinterFactory) {
        self.factory = factory
    }

    var endCalls: Int { lock.withLock { endCallCount } }

    func temporaryCredential(grantEndsAt: Date) async throws -> R2TemporaryCredential {
        _ = grantEndsAt
        return try lock.withLock {
            if ended { throw R2ProviderError.grantEnded }
            if let error = factory.error { throw error }
            if let cached { return cached }
            let now = factory.clock.now()
            let expiration = factory.grantEndsAt ?? now.addingTimeInterval(15 * 60)
            let serial = factory.nextSerial()
            let minted = R2TemporaryCredential(
                accessKeyId: "AKIAFIXTURE",
                secretAccessKey: "fixture-parent-secret-\(serial)",
                expiration: expiration
            )
            cached = minted
            return minted
        }
    }

    func endGrant() async {
        lock.withLock {
            endCallCount += 1
            ended = true
            cached = nil
        }
    }
}

final class FakeR2MinterFactory: @unchecked Sendable {
    let clock: FakeClock
    private let lock = NSLock()
    private var minters: [FakeR2Minter] = []
    private var serial = 0
    private var failure: (any Error)?
    private(set) var grantEndsAt: Date?

    init(clock: FakeClock) {
        self.clock = clock
    }

    var all: [FakeR2Minter] { lock.withLock { minters } }
    var error: (any Error)? { lock.withLock { failure } }
    var endCallCount: Int { all.reduce(0) { $0 + $1.endCalls } }

    func setError(_ error: any Error) { lock.withLock { failure = error } }

    func nextSerial() -> Int {
        lock.withLock {
            serial += 1
            return serial
        }
    }

    func make(_ credential: R2Credential, grantEndsAt: Date) -> any R2GrantMinting {
        _ = credential
        lock.withLock { self.grantEndsAt = grantEndsAt }
        let minter = FakeR2Minter(factory: self)
        lock.withLock { minters.append(minter) }
        return minter
    }
}
