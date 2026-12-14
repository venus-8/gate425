import Foundation
import Testing
@testable import Gate425

/// Refusal history writes from the broker, no duplicate on served, HistoryEvent mapper.
struct HistoryRefusalAndMappingTests {
    @Test func deniedBrokerCallWritesOneHistoryRowWithoutGrantID() async throws {
        let clock = FixedHistoryClock(instant: Date(timeIntervalSince1970: 1_700_700_000))
        let store = try await makeHistoryStore(clock: clock)
        defer { Task { await store.close() } }

        let h = BrokerHarness(
            script: .deny,
            historyRefusals: StoreHistoryRefusalSink(store: store)
        )
        _ = await h.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: "blocked", repos: nil,
                permissions: ["contents": .read], ttlHours: nil
            ),
            reason: "nope",
            peer: BrokerTests.claudePeer
        )
        // Fire-and-forget Task from the sink.
        try await Task.sleep(nanoseconds: 100_000_000)

        let rows = await store.fetchAll()
        #expect(rows.count == 1)
        let row = try #require(rows.first)
        #expect(row.outcome == HistoryOutcome.denied.rawValue)
        #expect(row.grantID == nil)
        #expect(row.errorCode == AgentErrorCode.denied.rawValue)
        #expect(row.owner == "acme")
        #expect(h.audit.records.isEmpty)
    }

    @Test func servedCallWritesExactlyOneHistoryRow() async throws {
        let clock = FixedHistoryClock(instant: Date(timeIntervalSince1970: 1_700_710_000))
        let store = try await makeHistoryStore(clock: clock)
        defer { Task { await store.close() } }

        let h = BrokerHarness(
            historyRefusals: StoreHistoryRefusalSink(store: store),
            extraAuditSinks: [HistoryAuditSink(store: store)]
        )
        _ = try await h.broker.githubToken(
            ValidatedGitHubTokenArguments(
                owner: "acme", repo: "gate425", repos: nil,
                permissions: ["contents": .read], ttlHours: nil
            ),
            reason: "ok",
            peer: BrokerTests.claudePeer
        ).get()
        try await Task.sleep(nanoseconds: 100_000_000)

        let rows = await store.fetchAll()
        #expect(rows.count == 1)
        let row = try #require(rows.first)
        #expect(row.outcome == HistoryOutcome.served.rawValue)
        #expect(row.grantID != nil)
        #expect(row.errorCode == nil)
        #expect(h.audit.records.count == 1)
    }

    @Test func walletOperationsKeepTheirIdentityWithoutCacheHits() async throws {
        let clock = FixedHistoryClock(instant: Date(timeIntervalSince1970: 1_700_000_000))
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("gate425-wallet-history-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("history.sqlite")
        let store = HistoryStore(fileURL: file, clock: clock)
        let record = WalletTests.record(WalletTests.walletA)
        let rpc = StubWalletHTTPClient()
        rpc.queueJSONRPC([
            "eth_chainId": .string("0x1"),
            "eth_getTransactionCount": .string("0x0"),
            "eth_getBlockByNumber": .object(["baseFeePerGas": .string("0x7")]),
            "eth_maxPriorityFeePerGas": .string("0x3b9aca00"),
            "eth_sendRawTransaction": .string(WalletTests.sampleTxHash),
        ])
        let h = BrokerHarness(
            wallets: { [record] },
            makeWalletMinter: { credential, grantEndsAt in
                WalletMinter(credential: credential, grantEndsAt: grantEndsAt, makeHTTP: { rpc })
            },
            historyRefusals: StoreHistoryRefusalSink(store: store),
            extraAuditSinks: [HistoryAuditSink(store: store)]
        )
        h.walletSecrets.pin(try FakeWalletSecretSource.abandonCredential(alias: record.alias))

        let relay = UUID().uuidString
        _ = try await h.walletAddress(reason: "first lookup", host: relay, relayName: "Test Relay").get()
        for reason in ["first send", "second send"] {
            let sent = try await h.walletSend(
                to: "0x0000000000000000000000000000000000000001", valueWei: "1",
                rpcURL: "https://rpc.example", reason: reason, host: relay, relayName: "Test Relay"
            ).get()
            #expect(sent.result.hash == WalletTests.sampleTxHash)
        }
        _ = try await h.walletAddress(reason: "second lookup", host: relay, relayName: "Test Relay").get()

        let denied = BrokerHarness(
            script: .deny,
            wallets: { [record] },
            historyRefusals: StoreHistoryRefusalSink(store: store)
        )
        _ = await denied.walletAddress(reason: "refused lookup", host: relay, relayName: "Test Relay")
        _ = await denied.walletSend(
            to: "0x0000000000000000000000000000000000000001", valueWei: "1",
            rpcURL: "https://rpc.example", reason: "refused send", host: relay, relayName: "Test Relay"
        )

        let snapshot = await h.broker.snapshot()
        let refused = await denied.broker.snapshot()
        let recent = snapshot.recentRequests + refused.recentRequests
        #expect(snapshot.grants.first?.tokenExpiresAt == nil)
        #expect(h.audit.records.count == 4)
        #expect(h.audit.records.allSatisfy { !$0.cached })
        #expect(h.audit.records.map { UnifiedLogAuditSink.message(for: $0).contains("operation=wallet_send") }
            == [false, true, true, false])
        #expect(denied.audit.records.isEmpty)
        #expect(recent.map(\.servedHow) == [
            .servedUnderExistingGrant, .servedUnderExistingGrant, .servedUnderExistingGrant,
            .approvedByPerson, .denied, .denied,
        ])

        try await eventually { await store.fetchAll().count == 6 }
        await store.close()
        let replay = HistoryStore(fileURL: file, clock: clock)
        #expect(await replay.open())
        let rows = await replay.fetchAll()
        await replay.close()
        #expect(rows.count == 6)

        for row in rows {
            let original = try #require(recent.first { $0.reason == row.reason })
            let mapped = HistoryEventMapping.recentGateRequest(from: row)
            #expect(mapped.op == original.op)
            #expect(mapped.servedHow == original.servedHow)
            #expect(mapped.outcome == original.outcome)
            #expect(mapped.host == original.host)
            #expect(mapped.relayName == "Test Relay")
            #expect(mapped.target == record.alias)
            #expect(!row.cached)
            let label = original.op == AgentOp.walletSend ? "wallet-send" : "wallet-address"
            #expect(UIFormatting.gateRecentDetailLine(op: mapped.op, target: mapped.target)
                == "\(label) · \(record.alias)")
        }
    }

    @Test func mapperServedHowForEachCase() {
        let base = Date(timeIntervalSince1970: 1_700_720_000)
        let approved = sampleHistoryEvent(
            at: base, authorizedNow: true, cached: false,
            outcome: .served, errorCode: nil
        )
        #expect(HistoryEventMapping.servedHow(from: approved) == .approvedByPerson)
        let mappedApproved = HistoryEventMapping.recentGateRequest(from: approved)
        #expect(mappedApproved.servedHow == .approvedByPerson)
        #expect(mappedApproved.tier == nil)
        #expect(mappedApproved.op == AgentOp.githubToken)
        #expect(mappedApproved.outcome == .served)

        let cached = sampleHistoryEvent(
            at: base, authorizedNow: false, cached: true,
            outcome: .served, errorCode: nil
        )
        #expect(HistoryEventMapping.servedHow(from: cached) == .tokenReusedFromCache)

        let underGrant = sampleHistoryEvent(
            at: base, authorizedNow: false, cached: false,
            outcome: .served, errorCode: nil
        )
        #expect(HistoryEventMapping.servedHow(from: underGrant) == .servedUnderExistingGrant)

        let denied = sampleHistoryEvent(
            at: base, authorizedNow: false, cached: false,
            outcome: .denied, errorCode: AgentErrorCode.denied.rawValue, grantID: nil
        )
        #expect(HistoryEventMapping.servedHow(from: denied) == .denied)
        let mappedDenied = HistoryEventMapping.recentGateRequest(from: denied)
        #expect(mappedDenied.servedHow == .denied)
        #expect(mappedDenied.grantID == nil)
        #expect(mappedDenied.outcome == .denied)

        let timedOut = sampleHistoryEvent(
            at: base, authorizedNow: false, cached: false,
            outcome: .timedOut, errorCode: AgentErrorCode.timeout.rawValue, grantID: nil
        )
        #expect(HistoryEventMapping.servedHow(from: timedOut) == .timedOut)
        #expect(HistoryEventMapping.recentGateRequest(from: timedOut).outcome == .error)

        let failed = sampleHistoryEvent(
            at: base, authorizedNow: false, cached: false,
            outcome: .failed, errorCode: AgentErrorCode.upstreamError.rawValue
        )
        #expect(HistoryEventMapping.servedHow(from: failed) == .failed)

        let infisical = sampleHistoryEvent(
            at: base, authorizedNow: true, cached: false,
            outcome: .served, errorCode: nil, provider: AuditProvider.infisical.rawValue,
            owner: "prod-ci", repositories: []
        )
        let mappedInfisical = HistoryEventMapping.recentGateRequest(from: infisical)
        #expect(mappedInfisical.op == AgentOp.infisicalToken)
        #expect(mappedInfisical.target == "prod-ci")
    }
}

// MARK: - Helpers

private final class FixedHistoryClock: HistoryClock, @unchecked Sendable {
    var instant: Date
    init(instant: Date) { self.instant = instant }
    func now() -> Date { instant }
}

private func makeHistoryStore(clock: any HistoryClock) async throws -> HistoryStore {
    let url = FileManager.default.temporaryDirectory
        .appendingPathComponent("gate425-history-refusal-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    let fileURL = url.appendingPathComponent("history.sqlite")
    let store = HistoryStore(fileURL: fileURL, clock: clock)
    #expect(await store.open())
    return store
}

private func sampleHistoryEvent(
    at: Date,
    authorizedNow: Bool,
    cached: Bool,
    outcome: HistoryOutcome,
    errorCode: String?,
    grantID: UUID? = UUID(),
    provider: String = AuditProvider.github.rawValue,
    owner: String = "acme",
    repositories: [String] = ["gate425"]
) -> HistoryEvent {
    HistoryEvent(
        at: at,
        expiresAt: at.addingTimeInterval(TimeInterval(HistoryStore.retentionSeconds)),
        clientProduct: "claude",
        clientName: "Claude",
        agentPID: 1,
        processChain: "/usr/bin/claude",
        reason: "test",
        owner: owner,
        repositories: repositories,
        permissions: repositories.isEmpty ? [:] : ["contents": "read"],
        grantID: grantID,
        authorizedNow: authorizedNow,
        tokenExpiresAt: at.addingTimeInterval(3600),
        tokenFingerprint: cached ? "cachefp" : "freshfp",
        cached: cached,
        host: nil,
        relayName: nil,
        provider: provider,
        outcome: outcome.rawValue,
        errorCode: errorCode
    )
}
