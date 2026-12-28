import Foundation
import Testing
@testable import Gate425

private extension Result {
    var failure: Failure? {
        if case .failure(let failure) = self { return failure }
        return nil
    }
}

/// Recent-request detail fields and served-how values from the broker paths.
struct RecentRequestDetailTests {
    @Test func recentRequestDetailRecordsServedHowAndScopeFields() async throws {
        let relayID = UUID().uuidString
        let h = BrokerHarness()
        _ = try await h.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: "gate425", repos: nil,
                permissions: ["contents": .read], ttlHours: nil
            ),
            reason: "open a PR",
            peer: BrokerTests.claudePeer,
            host: relayID,
            relayName: "mini"
        ).get()
        var recent = await h.broker.snapshot().recentRequests
        let approved = try #require(recent.first)
        #expect(approved.servedHow == .approvedByPerson)
        #expect(approved.owner == "acme")
        #expect(approved.repositories == ["gate425"])
        #expect(approved.permissions["contents"] == "read")
        #expect(approved.reason == "open a PR")
        #expect(approved.clientExecutablePath == BrokerTests.claude.detail)
        #expect(approved.relayName == "mini")
        #expect(approved.host == relayID)
        #expect(approved.errorCode == nil)
        #expect(approved.tier == .login)
        #expect(approved.grantID != nil)
        #expect(approved.outcome == .served)

        // Existing grant covers a later request; same token fingerprint → cache.
        _ = try await h.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: "gate425", repos: nil,
                permissions: ["contents": .read], ttlHours: nil
            ),
            reason: "again",
            peer: BrokerTests.claudePeer,
            host: relayID,
            relayName: "mini"
        ).get()
        recent = await h.broker.snapshot().recentRequests
        let cached = try #require(recent.first)
        #expect(cached.servedHow == .tokenReusedFromCache)
        #expect(cached.grantID == approved.grantID)
        #expect(cached.reason == "again")

        // Same login covers another repo → new mint, no sheet → served under existing grant.
        _ = try await h.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: "tools", repos: nil,
                permissions: ["issues": .write], ttlHours: nil
            ),
            reason: "other repo",
            peer: BrokerTests.claudePeer,
            host: relayID,
            relayName: "mini"
        ).get()
        recent = await h.broker.snapshot().recentRequests
        let underGrant = try #require(recent.first)
        #expect(underGrant.servedHow == .servedUnderExistingGrant)
        #expect(underGrant.tier == .login)
        #expect(underGrant.target == "tools")
        #expect(underGrant.grantID == approved.grantID)

        // Elevation is a separate sheet and tier.
        _ = try await h.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: nil, repos: nil,
                permissions: ["workflows": .write], ttlHours: nil
            ),
            reason: "owner-wide",
            peer: BrokerTests.claudePeer
        ).get()
        recent = await h.broker.snapshot().recentRequests
        let elevated = try #require(recent.first)
        #expect(elevated.servedHow == .approvedByPerson)
        #expect(elevated.tier == .elevation)
        #expect(elevated.repositories == ["*"])

        let denyHarness = BrokerHarness(script: .deny)
        _ = await denyHarness.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: "blocked", repos: nil,
                permissions: ["contents": .read], ttlHours: nil
            ),
            reason: "nope",
            peer: BrokerTests.claudePeer
        )
        let denied = try #require(await denyHarness.broker.snapshot().recentRequests.first)
        #expect(denied.servedHow == .denied)
        #expect(denied.errorCode == AgentErrorCode.denied.rawValue)
        #expect(denied.outcome == .denied)
        #expect(denied.owner == "acme")
        #expect(denied.grantID == nil)

        let timeoutHarness = BrokerHarness(script: .hang, approvalTimeout: 0.2)
        _ = await timeoutHarness.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: "slow", repos: nil,
                permissions: ["contents": .read], ttlHours: nil
            ),
            reason: "wait",
            peer: BrokerTests.claudePeer
        )
        let timedOut = try #require(await timeoutHarness.broker.snapshot().recentRequests.first)
        #expect(timedOut.servedHow == .timedOut)
        #expect(timedOut.errorCode == AgentErrorCode.timeout.rawValue)
        #expect(timedOut.outcome == .error)

        let failHarness = BrokerHarness()
        failHarness.minters.setError(GitHubProviderError.upstream(status: 500, message: "boom"))
        _ = await failHarness.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: "x", repos: nil,
                permissions: ["contents": .read], ttlHours: nil
            ),
            reason: "mint fail",
            peer: BrokerTests.claudePeer
        )
        let failed = try #require(await failHarness.broker.snapshot().recentRequests.first)
        #expect(failed.servedHow == .failed)
        #expect(failed.errorCode == AgentErrorCode.upstreamError.rawValue)
        #expect(failed.grantID != nil, "grant was authorized before mint failed")

        let prod = BrokerTests.identityRecord(BrokerTests.identityA, alias: "prod-ci")
        let infisicalHarness = BrokerHarness(identities: { @Sendable in [prod] })
        _ = try await infisicalHarness.infisical(identity: "prod-ci", reason: "secrets").get()
        let infisicalRow = try #require(await infisicalHarness.broker.snapshot().recentRequests.first)
        #expect(infisicalRow.op == AgentOp.infisicalToken)
        #expect(infisicalRow.owner == "prod-ci")
        #expect(infisicalRow.target == "prod-ci")
        #expect(infisicalRow.servedHow == .approvedByPerson)
        #expect(infisicalRow.tier == .login)
        #expect(infisicalRow.repositories.isEmpty)
        #expect(infisicalRow.permissions.isEmpty)
        #expect(infisicalRow.reason == "secrets")
        #expect(infisicalRow.clientExecutablePath == BrokerTests.claude.detail)
        #expect(infisicalRow.grantID != nil)

        _ = try await infisicalHarness.infisical(identity: "prod-ci", reason: "again").get()
        let infisicalSecond = try #require(await infisicalHarness.broker.snapshot().recentRequests.first)
        #expect(
            infisicalSecond.servedHow == .tokenReusedFromCache
                || infisicalSecond.servedHow == .servedUnderExistingGrant
        )

        let cluster = BrokerTests.clusterRecord(BrokerTests.clusterA, alias: "prod-k8s")
        let k8sHarness = BrokerHarness(clusters: { @Sendable in [cluster] })
        _ = try await k8sHarness.kubernetes(cluster: "prod-k8s", reason: "pods").get()
        let k8sRow = try #require(await k8sHarness.broker.snapshot().recentRequests.first)
        #expect(k8sRow.op == AgentOp.kubernetesToken)
        #expect(k8sRow.owner == "prod-k8s")
        #expect(k8sRow.target == "prod-k8s")
        #expect(k8sRow.servedHow == .approvedByPerson)
        #expect(k8sRow.tier == .login)
        #expect(k8sRow.reason == "pods")
        #expect(k8sRow.clientExecutablePath == BrokerTests.claude.detail)
        #expect(k8sRow.grantID != nil)
    }
}
