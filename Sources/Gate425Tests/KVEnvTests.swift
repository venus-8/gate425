import Foundation
import LocalAuthentication
import Testing

@testable import Gate425

// `kv_env`: CLI argument rules, shell quoting, the broker's per-source grant with fakes, the
// wire handler. Nothing here touches the keychain, the network or a file
// under the repo.

// MARK: - Arguments and quoting

@Suite struct KVEnvArgumentsTests {
    private func cli(_ arguments: [String]) -> Result<ValidatedKVEnvArguments, KVEnvCLIParser.ParseError> {
        KVEnvCLIParser.parse(arguments)
    }

    @Test func exactlyOneSelectorIsRequired() {
        #expect(cli(["--source", "cloudflare-demo", "CF_DNS_TOKEN"]) == .success(
            ValidatedKVEnvArguments(selector: .source("cloudflare-demo"), keys: ["CF_DNS_TOKEN"])
        ))
        #expect(cli(["--uid", "kv_7f3a9c", "CF_DNS_TOKEN"]) == .success(
            ValidatedKVEnvArguments(selector: .uid("kv_7f3a9c"), keys: ["CF_DNS_TOKEN"])
        ))
        // Keys may come before the flag.
        #expect(cli(["CF_DNS_TOKEN", "--uid", "kv_7f3a9c"]) == .success(
            ValidatedKVEnvArguments(selector: .uid("kv_7f3a9c"), keys: ["CF_DNS_TOKEN"])
        ))
        #expect(cli(["CF_DNS_TOKEN"]).failureMessage != nil)
        #expect(cli(["--source", "a", "--uid", "kv_7f3a9c", "K"]).failureMessage != nil)
        #expect(cli(["--source", "a", "--source", "b", "K"]).failureMessage != nil)
        #expect(cli(["--uid", "kv_7f3a9c", "--uid", "kv_7f3a9d", "K"]).failureMessage != nil)
        #expect(cli(["--source"]).failureMessage != nil)
        #expect(cli(["--source", "  ", "K"]).failureMessage != nil)
    }

    @Test func keysAreOneToHundredValidDistinctNames() {
        #expect(cli(["--source", "a"]).failureMessage != nil)
        #expect(cli(["--source", "a", "1BAD"]).failureMessage?.contains("1BAD") == true)
        #expect(cli(["--source", "a", "BAD-NAME"]).failureMessage != nil)
        #expect(cli(["--source", "a", "A", "B", "A"]).failureMessage?.contains("A") == true)
        #expect(cli(["--source", "a", "--request", "x", "K"]).failureMessage != nil)
        #expect(cli(["--source", "a", "-"]).failureMessage != nil)
        let hundred = (0..<100).map { "K\($0)" }
        #expect(cli(["--source", "a"] + hundred) == .success(
            ValidatedKVEnvArguments(selector: .source("a"), keys: hundred)
        ))
        #expect(cli(["--source", "a"] + hundred + ["K100"]).failureMessage != nil)
    }

    @Test func wireParseMirrorsTheCLIRules() throws {
        let ok = try ValidatedKVEnvArguments.parse([
            "source": .string("cloudflare-demo"),
            "keys": .array([.string("CF_DNS_TOKEN"), .string("HCLOUD_TOKEN")]),
        ])
        #expect(ok.selector == .source("cloudflare-demo"))
        #expect(ok.keys == ["CF_DNS_TOKEN", "HCLOUD_TOKEN"])
        #expect(try ValidatedKVEnvArguments.parse(ok.wireArgs) == ok)

        let bad: [[String: AgentJSON]?] = [
            nil,
            [:],
            ["keys": .array([.string("K")])],
            ["source": .string("a"), "uid": .string("kv_7f3a9c"), "keys": .array([.string("K")])],
            ["source": .string("a"), "keys": .array([])],
            ["source": .string("a"), "keys": .array([.string("K"), .string("K")])],
            ["source": .string("a"), "keys": .array([.string("not valid")])],
            ["source": .string("a"), "keys": .array([.number(1)])],
            ["source": .string("a"), "keys": .string("K")],
            ["source": .string("a\nb"), "keys": .array([.string("K")])],
            ["source": .string("a"), "keys": .array([.string("K")]), "ttl_hours": .number(1)],
            ["source": .string("a"), "keys": .array((0...100).map { .string("K\($0)") })],
        ]
        for args in bad {
            do {
                _ = try ValidatedKVEnvArguments.parse(args)
                Issue.record("accepted \(String(describing: args))")
            } catch {
                #expect(error.code == AgentErrorCode.badRequest.rawValue)
            }
        }
    }

    @Test func keyNameRuleEqualsKVCredentials() {
        let samples = [
            "A", "a", "_", "_1", "CF_DNS_TOKEN", "a1_B2", "", "1A", "A-B", "A B", "A.B", "é", "Aé",
            "A\n", "A=", "$A", String(repeating: "A", count: 128), String(repeating: "A", count: 129),
        ]
        for name in samples {
            #expect(
                ValidatedKVEnvArguments.isValidKeyName(name) == KVCredential.isValidKeyName(name),
                "differs for \(name.debugDescription)"
            )
        }
    }

    @Test func exitCodesForTheKVCases() {
        #expect(GateExit.status(forCode: AgentErrorCode.notFound.rawValue) == 7)
        #expect(GateExit.status(forCode: AgentErrorCode.badRequest.rawValue) == 8)
        #expect(GateExit.usage == 64)
        #expect(AgentOp.known.contains(AgentOp.kvEnv))
        #expect(AgentOp.kvEnv == "kv_env")
        #expect(VersionLine.usage.contains("gate425 kv-env (--source <name> | --uid <uid>) KEY [KEY...]"))
    }

    // MARK: Quoting

    @Test func exportLinesFollowArgumentOrderAndQuoteEveryValue() throws {
        let lines = try #require(KVEnvCLIFormatting.exportLines(
            keys: ["Z_LAST_ALPHABETICALLY_FIRST_ASKED", "A_FIRST"],
            values: ["A_FIRST": "it's", "Z_LAST_ALPHABETICALLY_FIRST_ASKED": "plain"]
        ))
        #expect(lines == "export Z_LAST_ALPHABETICALLY_FIRST_ASKED='plain'\nexport A_FIRST='it'\\''s'")
    }

    @Test func aPartialResultNeverProducesExportLines() {
        #expect(KVEnvCLIFormatting.exportLines(keys: ["A", "B"], values: ["A": "x"]) == nil)
        #expect(KVEnvCLIFormatting.exportLines(keys: ["A B"], values: ["A B": "x"]) == nil)
    }

    @Test func evalRoundTripsTrickyValuesThroughPOSIXSh() throws {
        let values = [
            "plain",
            "it's",
            "'",
            "''quoted''",
            "$HOME `echo pwned` $(echo pwned) \"dq\" \\ back",
            "line1\nline2\n",
            "  leading and trailing  ",
            "-n",
            "; touch /nonexistent/never #",
            "ключ-значение",
            "a=b c=d",
        ]
        for value in values {
            let output = try #require(KVEnvCLIFormatting.exportLines(keys: ["SECRET"], values: ["SECRET": value]))
            #expect(try Self.shell(output, printing: "SECRET") == value, "value \(value.debugDescription)")
        }
        let two = try #require(KVEnvCLIFormatting.exportLines(
            keys: ["ONE", "TWO"],
            values: ["ONE": "a'b", "TWO": "c\nd"]
        ))
        #expect(try Self.shell(two, printing: "ONE") == "a'b")
        #expect(try Self.shell(two, printing: "TWO") == "c\nd")
    }

    private static func shell(_ output: String, printing key: String) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", "eval \"$OUT\"; printf %s \"$\(key)\""]
        process.environment = ["OUT": output, "PATH": "/usr/bin:/bin"]
        let pipe = Pipe()
        process.standardOutput = pipe
        try process.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return String(decoding: data, as: UTF8.self)
    }

    // MARK: Reply mapping

    @Test func processMapsTheReplyOntoExportsOrMissing() throws {
        let keys = ["B", "A"]
        let complete: AgentJSON = .object([
            "source": .string("s"), "uid": .string("kv_000001"),
            "secrets": .object(["A": .string("1"), "B": .string("2"), "EXTRA": .string("x")]),
            "missing": .array([]),
        ])
        #expect(KVEnvCLIFormatting.process(complete, keys: keys) == .exports("export B='2'\nexport A='1'"))

        let reported: AgentJSON = .object([
            "secrets": .object([:]), "missing": .array([.string("A"), .string("NOT_ASKED")]),
        ])
        #expect(KVEnvCLIFormatting.process(reported, keys: keys) == .missing(["B", "A"]))

        // A reply that lacks a requested value is missing, whatever it claims.
        let short: AgentJSON = .object(["secrets": .object(["A": .string("1")]), "missing": .array([])])
        #expect(KVEnvCLIFormatting.process(short, keys: keys) == .missing(["B"]))

        #expect(KVEnvCLIFormatting.process(.string("x"), keys: keys) == nil)
        #expect(KVEnvCLIFormatting.process(.object(["secrets": .string("x")]), keys: keys) == nil)
        #expect(KVEnvCLIFormatting.process(.object(["secrets": .object(["A": .number(1)])]), keys: keys) == nil)
    }
}

private extension Result {
    var failureMessage: String? {
        if case .failure(let error) = self {
            return (error as? KVEnvCLIParser.ParseError)?.message ?? String(describing: error)
        }
        return nil
    }
}

// MARK: - Fakes

private enum KVFixture {
    static let cloudflareID = UUID(uuidString: "7F3A9C00-0000-0000-0000-000000000001")!
    static let otherID = UUID(uuidString: "AB12CD00-0000-0000-0000-000000000002")!
    static let created = Date(timeIntervalSince1970: 1_790_000_000)

    static let cloudflareFields = [
        "CF_DNS_TOKEN": "cf-secret-value-1",
        "HCLOUD_TOKEN": "hc-secret-value-1",
        "DOCKER_PASSWORD": "dk-secret-value-1",
    ]

    static func record(
        id: UUID = cloudflareID,
        name: String = "cloudflare-demo",
        fields: [String: String] = cloudflareFields,
        updatedAt: Date = created
    ) -> KVSourceRecord {
        KVSourceRecord(
            id: id,
            name: name,
            keyNames: Array(fields.keys),
            keychainAccount: KVSourceRecord.keychainAccount(for: id),
            createdAt: created,
            updatedAt: updatedAt
        )
    }
}

private final class FakeKVSecretSource: KVSecretSource, @unchecked Sendable {
    private let lock = NSLock()
    private var loadCount = 0
    private var fieldsByID: [UUID: [String: String]] = [KVFixture.cloudflareID: KVFixture.cloudflareFields]
    private var error: (any Error)?

    var loads: Int { lock.withLock { loadCount } }

    func setFields(_ fields: [String: String], for id: UUID) {
        lock.withLock { fieldsByID[id] = fields }
    }

    func setLoadError(_ value: (any Error)?) {
        lock.withLock { error = value }
    }

    func store(_ credential: KVCredential, for record: KVSourceRecord, authorization: VaultAuthorization?) throws {}

    func load(for record: KVSourceRecord, authorization: VaultAuthorization) throws -> KVCredential {
        let (fields, failure) = lock.withLock { () -> ([String: String]?, (any Error)?) in
            loadCount += 1
            return (fieldsByID[record.id], error)
        }
        #expect(!authorization.isInvalidated, "the broker handed the KV source a spent authorization")
        if let failure { throw failure }
        guard let fields else { throw VaultError.notConfigured }
        return try KVCredential(fields: fields)
    }

    func remove(for record: KVSourceRecord) throws {}
}

private struct KVHarness {
    let clock = FakeClock()
    let authorizer: FakeAuthorizer
    let source = FakeKVSecretSource()
    let r2Source = FakeR2SecretSource()
    let infisicalSource = FakeInfisicalSecretSource()
    let infisicalMinters: FakeInfisicalMinterFactory
    let kubernetesSource = FakeKubernetesSecretSource()
    let kubernetesMinters: FakeKubernetesMinterFactory
    let audit = FakeAuditSink()
    let records: MutableBox<[KVSourceRecord]>
    let broker: Broker

    init(
        script: FakeAuthorizer.Script = .verify,
        records initial: [KVSourceRecord] = [KVFixture.record()],
        highRiskSources: HighRiskSourceStore = HighRiskSourceStore(),
        sourceGroupSettings: SourceGroupSettingsStore = SourceGroupSettingsStore(),
        r2Profiles: [R2ProfileRecord] = [],
        r2Seconds: Int = 15 * 60,
        infisicalIdentities: [InfisicalIdentityRecord] = [],
        kubernetesClusters: [KubernetesClusterRecord] = [],
        brokerAuthorizer: (any Authorizer)? = nil,
        highRiskSeconds: Int = HighRiskGrantDuration.defaultSeconds,
        protection: @escaping @Sendable () -> ApprovalProtection = {
            ApprovalProtection(biometry: true, passwordApproval: false)
        }
    ) {
        let authorizer = FakeAuthorizer(script)
        let minters = FakeMinterFactory(clock: clock)
        let r2Minters = FakeR2MinterFactory(clock: clock)
        let infisicalMinters = FakeInfisicalMinterFactory(clock: clock)
        self.infisicalMinters = infisicalMinters
        let kubernetesMinters = FakeKubernetesMinterFactory(clock: clock)
        self.kubernetesMinters = kubernetesMinters
        let records = MutableBox(initial)
        self.authorizer = authorizer
        self.records = records
        let githubFactory: Broker.MinterFactory = { factor in minters.make(factor) }
        let sources: @Sendable () -> [KVSourceRecord] = { records.value }
        self.broker = Broker(
            policy: BrokerTests.policy,
            authorizer: brokerAuthorizer ?? authorizer,
            keySource: FakeKeySource(),
            makeMinter: githubFactory,
            audit: audit,
            clock: clock,
            ttlRange: { GrantTTLRange.standard },
            listApps: { [] },
            infisicalIdentities: { infisicalIdentities },
            infisicalSecrets: infisicalSource,
            makeInfisicalMinter: { infisicalMinters.make($0) },
            kubernetesClusters: { kubernetesClusters },
            kubernetesSecrets: kubernetesSource,
            makeKubernetesMinter: { credential, id, expiry in
                kubernetesMinters.make(credential, recordID: id, grantEndsAt: expiry)
            },
            r2Profiles: { r2Profiles },
            r2Secrets: r2Source,
            makeR2Minter: { credential, grantEndsAt in r2Minters.make(credential, grantEndsAt: grantEndsAt) },
            r2Seconds: { r2Seconds },
            kvSources: sources,
            kvSecrets: source,
            highRiskSources: highRiskSources,
            sourceGroupSettings: sourceGroupSettings,
            highRiskSeconds: { highRiskSeconds },
            protection: protection
        )
    }

    func kvEnv(
        _ selector: KVEnvSelector = .source("cloudflare-demo"),
        keys: [String] = ["CF_DNS_TOKEN"],
        peer: AgentPeer = BrokerTests.claudePeer,
        reason: String? = "terragrunt plan",
        host: String? = nil,
        relayName: String? = nil
    ) async -> Result<KVEnvReply, BrokerFailure> {
        await broker.kvEnv(
            ValidatedKVEnvArguments(selector: selector, keys: keys),
            reason: reason,
            peer: peer,
            host: host,
            relayName: relayName
        )
    }
}

private extension Result where Failure == BrokerFailure {
    var brokerFailure: BrokerFailure? {
        if case .failure(let failure) = self { return failure }
        return nil
    }
}

// MARK: - Broker

@Suite struct KVEnvBrokerTests {
    @Test func sourceGroupKVApprovalStagesEveryCredentialBeforeCreatingGrants() async throws {
        let suite = "Gate425Tests.kv.group.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let trigger = KVFixture.record(updatedAt: KVFixture.created.addingTimeInterval(0.375))
        let member = KVFixture.record(
            id: KVFixture.otherID, name: "node", fields: ["NODE_TOKEN": "node-secret"],
            updatedAt: KVFixture.created.addingTimeInterval(0.625)
        )
        let third = KVFixture.record(id: UUID(), name: "cache", fields: ["CACHE_TOKEN": "cache-secret"])
        let transitive = KVFixture.record(id: UUID(), name: "outside", fields: ["OUTSIDE_TOKEN": "outside-secret"])
        let sourceGroups = SourceGroupSettingsStore(defaults: defaults)
        sourceGroups.enabled = true
        #expect(sourceGroups.save([
            SourceGroup(label: "infra", risk: .ordinary, sourceIDs: [trigger.id, member.id]),
            SourceGroup(label: "shared", risk: .ordinary, sourceIDs: [trigger.id, member.id, third.id]),
            SourceGroup(label: "transitive", risk: .ordinary, sourceIDs: [member.id, transitive.id])
        ]))
        let h = KVHarness(
            records: [trigger, member, third, transitive],
            highRiskSources: HighRiskSourceStore(defaults: defaults),
            sourceGroupSettings: sourceGroups
        )
        h.source.setFields(["NODE_TOKEN": "node-secret"], for: member.id)
        h.source.setFields(["CACHE_TOKEN": "cache-secret"], for: third.id)
        h.source.setFields(["OUTSIDE_TOKEN": "outside-secret"], for: transitive.id)

        _ = try await h.kvEnv().get()

        #expect(h.authorizer.callCount == 1)
        #expect(h.source.loads == 3)
        #expect(await h.broker.snapshot().grants.count == 3)
    }

    @Test func aPasswordSourceIsApprovedByPasswordOnAMacWithoutTouchID() async throws {
        var record = KVFixture.record()
        record.atRestMode = .password
        let h = KVHarness(records: [record], protection: {
            ApprovalProtection(biometry: false, passwordApproval: true)
        })

        _ = try await h.kvEnv().get()

        #expect(h.authorizer.requests.map(\.factor) == [.password])
        #expect(await h.broker.snapshot().grants.map(\.approvedVia) == [.password])
    }

    @Test(arguments: [VaultAtRestMode.password, .biometric])
    func aPasswordApprovalTakesInOnlyPasswordGroupMembers(member: VaultAtRestMode) async throws {
        let suite = "Gate425Tests.kv.password-group.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        var clusterDraft = BrokerTests.clusterRecord(BrokerTests.clusterA)
        clusterDraft.atRestMode = .password
        var identityDraft = BrokerTests.identityRecord(BrokerTests.identityA)
        identityDraft.atRestMode = member
        let cluster = clusterDraft
        let identity = identityDraft
        let groups = SourceGroupSettingsStore(defaults: defaults)
        groups.enabled = true
        #expect(groups.save([
            SourceGroup(label: "infra", risk: .ordinary, sourceIDs: [cluster.id, identity.id])
        ]))
        let h = KVHarness(
            highRiskSources: HighRiskSourceStore(defaults: defaults),
            sourceGroupSettings: groups,
            infisicalIdentities: [identity],
            kubernetesClusters: [cluster],
            protection: { ApprovalProtection(biometry: false, passwordApproval: true) }
        )
        // The production loads leave the authorization to the broker, and a group loads twice.
        h.infisicalSource.setInvalidateOnLoad(false)
        h.kubernetesSource.setInvalidateOnLoad(false)

        _ = try await h.broker.kubernetesToken(
            ValidatedKubernetesTokenArguments(cluster: nil, ttlSeconds: nil, expirationSeconds: nil),
            reason: "run agents", peer: BrokerTests.claudePeer, host: nil, relayName: nil
        ).get()

        let together = member == .password
        #expect(h.authorizer.requests.map(\.batchMembers.count) == [together ? 1 : 0])
        #expect(h.infisicalSource.loads == (together ? 1 : 0))
        #expect(await h.broker.snapshot().grants.map(\.approvedVia)
            == Array(repeating: .password, count: together ? 2 : 1))
    }

    @Test func sourceGroupCombinedLimitIncludesTriggerAndFallsBackToRequestedSource() async throws {
        let suite = "Gate425Tests.kv.group-limit.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let trigger = KVFixture.record()
        let first = KVFixture.record(id: UUID(), name: "first", fields: ["FIRST": "first-secret"])
        let second = KVFixture.record(id: UUID(), name: "second", fields: ["SECOND": "second-secret"])
        let groups = SourceGroupSettingsStore(defaults: defaults)
        groups.memberLimit = 2
        groups.enabled = true
        #expect(groups.save([
            SourceGroup(label: "one", risk: .ordinary, sourceIDs: [trigger.id, first.id]),
            SourceGroup(label: "two", risk: .ordinary, sourceIDs: [trigger.id, second.id])
        ]))
        let h = KVHarness(records: [trigger, first, second], sourceGroupSettings: groups)
        let result = await h.kvEnv()
        _ = try result.get()
        #expect(h.authorizer.callCount == 1)
        #expect(await h.broker.snapshot().grants.count == 1)
    }

    @Test func concurrentRequestsForDifferentGroupMembersShareOneApproval() async throws {
        let suite = "Gate425Tests.kv.group-parallel.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let trigger = KVFixture.record()
        let member = KVFixture.record(id: KVFixture.otherID, name: "node", fields: ["NODE": "node-secret"])
        let groups = SourceGroupSettingsStore(defaults: defaults)
        groups.enabled = true
        #expect(groups.save([SourceGroup(label: "infra", risk: .ordinary, sourceIDs: [trigger.id, member.id])]))
        let authorizer = FakeAuthorizer(.gated)
        let h = KVHarness(records: [trigger, member], sourceGroupSettings: groups, brokerAuthorizer: authorizer)
        h.source.setFields(["NODE": "node-secret"], for: member.id)
        defer { authorizer.release() }
        let first = Task { await h.kvEnv(.source("cloudflare-demo")) }
        try await eventually { await h.broker.snapshot().pendingAuthorizations.count == 1 }
        let second = Task { await h.kvEnv(.source("node"), keys: ["NODE"]) }
        try await eventually {
            await h.broker.snapshot().pendingAuthorizations.first?.waiters == 2
        }
        authorizer.release()
        _ = try await first.value.get()
        _ = try await second.value.get()
        #expect(authorizer.callCount == 1)
        #expect(await h.broker.snapshot().grants.count == 2)
        let issued = authorizer.issued
        let invalidated = issued.allSatisfy { $0.isInvalidated }
        #expect(issued.count == 1)
        #expect(invalidated)
    }

    @Test func relayedGroupCreatesOneGrantAuditPerMemberWithoutDeliveryForUnusedMember() async throws {
        let suite = "Gate425Tests.kv.group-relay-audit.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let trigger = KVFixture.record()
        let member = KVFixture.record(id: KVFixture.otherID, name: "node", fields: ["NODE_TOKEN": "node-secret"])
        let group = SourceGroup(label: "infra", risk: .ordinary, sourceIDs: [trigger.id, member.id])
        let groups = SourceGroupSettingsStore(defaults: defaults)
        groups.enabled = true
        #expect(groups.save([group]))
        let h = KVHarness(records: [trigger, member], highRiskSources: HighRiskSourceStore(defaults: defaults), sourceGroupSettings: groups)
        h.source.setFields(["NODE_TOKEN": "node-secret"], for: member.id)
        let relayID = UUID().uuidString

        _ = try await h.kvEnv(host: relayID, relayName: "build Mac").get()

        #expect(h.authorizer.callCount == 1)
        #expect(h.audit.records.count == 1)
        #expect(h.audit.records[0].host == relayID)
        #expect(h.audit.records[0].relayName == "build Mac")
        let events = h.audit.sourceGroupGrants
        #expect(events.count == 2)
        #expect(Set(events.map(\.sourceID)) == [trigger.id, member.id])
        #expect(events.allSatisfy { $0.groupID == group.id && $0.groupLabel == "infra" && $0.risk == .ordinary })
        #expect(events.allSatisfy { $0.host == relayID && $0.relayName == "build Mac" })
        #expect(!events.contains { $0.sourceName.contains("node-secret") })
    }

    @Test func sourceGroupKVFailureCreatesNoPartialNewGrants() async throws {
        let suite = "Gate425Tests.kv.group-failure.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let trigger = KVFixture.record()
        let member = KVFixture.record(id: KVFixture.otherID, name: "node", fields: ["NODE_TOKEN": "node-secret"])
        let sourceGroups = SourceGroupSettingsStore(defaults: defaults)
        sourceGroups.enabled = true
        #expect(sourceGroups.save([SourceGroup(label: "infra", risk: .ordinary, sourceIDs: [trigger.id, member.id])]))
        let h = KVHarness(
            records: [trigger, member],
            highRiskSources: HighRiskSourceStore(defaults: defaults),
            sourceGroupSettings: sourceGroups
        )
        h.source.setFields(["CHANGED_TOKEN": "changed"], for: member.id)

        #expect(await h.kvEnv().brokerFailure?.code == .denied)
        #expect(h.authorizer.callCount == 1)
        #expect(h.source.loads == 2)
        #expect(await h.broker.snapshot().grants.isEmpty)
    }

    @Test func sourceGroupKVAndR2ShareOneApprovalAndIssueSeparateGrants() async throws {
        let suite = "Gate425Tests.kv.r2-group.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let trigger = KVFixture.record()
        let profileID = UUID(uuidString: "33333333-3333-5555-6666-777777777777")!
        let profile = R2ProfileRecord(
            id: profileID, alias: "archive", keychainAccount: R2ProfileRecord.keychainAccount(for: profileID),
            importedAt: KVFixture.created.addingTimeInterval(0.375)
        )
        let groups = SourceGroupSettingsStore(defaults: defaults)
        groups.enabled = true
        #expect(groups.save([SourceGroup(label: "infra", risk: .ordinary, sourceIDs: [trigger.id, profile.id])]))
        let h = KVHarness(
            records: [trigger], highRiskSources: HighRiskSourceStore(defaults: defaults),
            sourceGroupSettings: groups, r2Profiles: [profile], r2Seconds: 1_007
        )
        h.r2Source.setInvalidateOnLoad(false)

        _ = try await h.kvEnv().get()

        #expect(h.authorizer.callCount == 1)
        #expect(h.source.loads == 1)
        #expect(h.r2Source.loads == 1)
        let grants = await h.broker.snapshot().grants
        #expect(grants.count == 2)
        #expect(Set(grants.map(\.provider)) == [.kv, .r2])
        let r2Grant = try #require(grants.first(where: { $0.provider == .r2 }))
        #expect(r2Grant.ttlSeconds == 1_007)
        #expect(r2Grant.expiresAt == h.clock.start.addingTimeInterval(1_007))
        let aws = try await h.broker.awsCredential(
            ValidatedAwsCredentialArguments(profile: "archive"), reason: "plan",
            peer: BrokerTests.claudePeer, host: nil, relayName: nil
        ).get()
        #expect(aws.profileID == profile.id)
        #expect(h.authorizer.callCount == 1)
        #expect(h.r2Source.loads == 1)
    }

    @Test func sourceGroupKVAndInfisicalPreserveRestrictedCredentialWithoutMinting() async throws {
        let suite = "Gate425Tests.kv.infisical-group.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let kv = KVFixture.record()
        let identity = BrokerTests.identityRecord(
            BrokerTests.identityA, alias: "secrets", displayHost: "https://app.infisical.com"
        )
        let groups = SourceGroupSettingsStore(defaults: defaults)
        groups.enabled = true
        #expect(groups.save([SourceGroup(label: "infra", risk: .ordinary, sourceIDs: [kv.id, identity.id])]))
        let h = KVHarness(
            records: [kv], highRiskSources: HighRiskSourceStore(defaults: defaults),
            sourceGroupSettings: groups, infisicalIdentities: [identity]
        )
        let allowed = InfisicalSecretLocation(projectID: "project", environment: "prod", secretPath: "/app", secretName: "TOKEN")
        let credential = try FakeInfisicalSecretSource.credential(alias: "secrets", displayHost: identity.displayHost)
            .withAllowedSecrets([allowed])
        h.infisicalSource.pin(credential)
        h.infisicalSource.setInvalidateOnLoad(false)

        _ = try await h.kvEnv().get()

        #expect(h.authorizer.callCount == 1)
        #expect(h.infisicalSource.loads == 1)
        #expect(h.infisicalMinters.issuedCount == 0)
        let grants = await h.broker.snapshot().grants
        #expect(grants.count == 2)
        #expect(Set(grants.map(\.provider)) == [.kv, .infisical])
        #expect(h.infisicalMinters.all.first?.allowedSecrets == [allowed])
    }

    @Test func sourceGroupInfisicalTriggerGrantsKVAndInfisicalTogether() async throws {
        let suite = "Gate425Tests.infisical.kv-group.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let kv = KVFixture.record()
        let identity = BrokerTests.identityRecord(
            BrokerTests.identityA, alias: "secrets", displayHost: "https://app.infisical.com"
        )
        let groups = SourceGroupSettingsStore(defaults: defaults)
        groups.enabled = true
        #expect(groups.save([SourceGroup(label: "infra", risk: .ordinary, sourceIDs: [kv.id, identity.id])]))
        let h = KVHarness(
            records: [kv], highRiskSources: HighRiskSourceStore(defaults: defaults),
            sourceGroupSettings: groups, infisicalIdentities: [identity]
        )
        h.infisicalSource.setInvalidateOnLoad(false)

        let reply = try await h.broker.infisicalToken(
            ValidatedInfisicalTokenArguments(identity: "secrets", ttlSeconds: nil), reason: "plan",
            peer: BrokerTests.claudePeer, host: nil, relayName: nil
        ).get()

        #expect(reply.identityID == identity.id)
        #expect(h.authorizer.callCount == 1)
        #expect(h.infisicalSource.loads == 1)
        #expect(h.infisicalMinters.issuedCount == 1)
        let grants = await h.broker.snapshot().grants
        #expect(grants.count == 2)
        #expect(Set(grants.map(\.provider)) == [.kv, .infisical])

        _ = try await h.kvEnv().get()
        #expect(h.authorizer.callCount == 1)
        #expect(h.source.loads == 1)
    }

    @Test func sourceGroupKVAndKubernetesStageWithoutRequestingToken() async throws {
        let suite = "Gate425Tests.kv.kubernetes-group.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let kv = KVFixture.record()
        let clusterID = UUID(uuidString: "44444444-4444-5555-6666-777777777777")!
        let cluster = KubernetesClusterRecord(
            id: clusterID, alias: "prod", serverHost: "k8s.example:6443", namespace: "agents",
            serviceAccount: "gate425", keychainAccount: KubernetesClusterRecord.keychainAccount(for: clusterID),
            importedAt: KVFixture.created.addingTimeInterval(0.375)
        )
        let groups = SourceGroupSettingsStore(defaults: defaults)
        groups.enabled = true
        #expect(groups.save([SourceGroup(label: "infra", risk: .ordinary, sourceIDs: [kv.id, cluster.id])]))
        let h = KVHarness(
            records: [kv], highRiskSources: HighRiskSourceStore(defaults: defaults),
            sourceGroupSettings: groups, kubernetesClusters: [cluster]
        )
        h.kubernetesSource.setInvalidateOnLoad(false)

        _ = try await h.kvEnv().get()

        #expect(h.authorizer.callCount == 1)
        #expect(h.kubernetesSource.loads == 1)
        #expect(h.kubernetesMinters.all.first?.tokenCalls == 0)
        let grants = await h.broker.snapshot().grants
        #expect(grants.count == 2)
        #expect(Set(grants.map(\.provider)) == [.kv, .kubernetes])
        let kube = try await h.broker.kubernetesToken(
            ValidatedKubernetesTokenArguments(cluster: "prod", ttlSeconds: nil, expirationSeconds: nil),
            reason: "plan", peer: BrokerTests.claudePeer, host: nil, relayName: nil
        ).get()
        #expect(kube.clusterID == cluster.id)
        #expect(h.authorizer.callCount == 1)
        #expect(h.kubernetesSource.loads == 1)
        #expect(h.kubernetesMinters.all.first?.tokenCalls == 1)
    }

    @Test func sourceGroupKubernetesTriggerGrantsKVAndKubernetesTogether() async throws {
        let suite = "Gate425Tests.kubernetes.kv-group.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let kv = KVFixture.record()
        let clusterID = UUID(uuidString: "44444444-4444-5555-6666-777777777777")!
        let cluster = KubernetesClusterRecord(
            id: clusterID, alias: "prod", serverHost: "k8s.example:6443", namespace: "agents",
            serviceAccount: "gate425", keychainAccount: KubernetesClusterRecord.keychainAccount(for: clusterID),
            importedAt: KVFixture.created.addingTimeInterval(0.375)
        )
        let groups = SourceGroupSettingsStore(defaults: defaults)
        groups.enabled = true
        #expect(groups.save([SourceGroup(label: "infra", risk: .ordinary, sourceIDs: [kv.id, cluster.id])]))
        let h = KVHarness(
            records: [kv], highRiskSources: HighRiskSourceStore(defaults: defaults),
            sourceGroupSettings: groups, kubernetesClusters: [cluster]
        )
        h.kubernetesSource.setInvalidateOnLoad(false)

        _ = try await h.broker.kubernetesToken(
            ValidatedKubernetesTokenArguments(cluster: "prod", ttlSeconds: nil, expirationSeconds: nil),
            reason: "plan", peer: BrokerTests.claudePeer, host: nil, relayName: nil
        ).get()

        #expect(h.authorizer.callCount == 1)
        #expect(h.kubernetesSource.loads == 1)
        #expect(h.kubernetesMinters.all.first?.tokenCalls == 1)
        #expect(await h.broker.snapshot().grants.count == 2)
        _ = try await h.kvEnv().get()
        #expect(h.authorizer.callCount == 1)
        #expect(h.source.loads == 1)
    }

    @Test func highRiskAppliesToAllKeysAndReusesApprovalUntilGrantExpiry() async throws {
        let suite = "Gate425Tests.highrisk.kv.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let h = KVHarness(highRiskSources: .init(defaults: defaults))
        _ = try await h.kvEnv().get()
        _ = await h.broker.setSourceHighRisk(KVFixture.cloudflareID, highRisk: true)
        #expect(await h.broker.snapshot().grants.isEmpty)

        _ = try await h.kvEnv(keys: ["HCLOUD_TOKEN"]).get()
        _ = try await h.kvEnv(keys: ["CF_DNS_TOKEN"]).get()
        #expect(h.authorizer.requests.map(\.highRiskSource) == [false, true])
        let grant = try #require(await h.broker.snapshot().grants.first)
        #expect(grant.ttlSeconds == HighRiskGrantDuration.defaultSeconds)
    }

    @Test func sourceGroupR2AndKVShareOneApprovalAndUsePerProviderTTLs() async throws {
        let suite = "Gate425Tests.r2.kv-group.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let kv = KVFixture.record()
        let profileID = UUID(uuidString: "33333333-3333-5555-6666-777777777777")!
        let profile = R2ProfileRecord(
            id: profileID, alias: "archive", keychainAccount: R2ProfileRecord.keychainAccount(for: profileID),
            importedAt: KVFixture.created.addingTimeInterval(0.375)
        )
        let groups = SourceGroupSettingsStore(defaults: defaults)
        groups.enabled = true
        #expect(groups.save([SourceGroup(label: "infra", risk: .ordinary, sourceIDs: [kv.id, profile.id])]))
        let h = KVHarness(
            records: [kv], highRiskSources: HighRiskSourceStore(defaults: defaults),
            sourceGroupSettings: groups, r2Profiles: [profile]
        )
        h.r2Source.setInvalidateOnLoad(false)

        _ = try await h.broker.awsCredential(
            ValidatedAwsCredentialArguments(profile: "archive"), reason: "plan",
            peer: BrokerTests.claudePeer, host: nil, relayName: nil
        ).get()

        #expect(h.authorizer.callCount == 1)
        #expect(h.r2Source.loads == 1)
        #expect(h.source.loads == 1)
        let grants = await h.broker.snapshot().grants
        #expect(grants.count == 2)
        let kvGrant = try #require(grants.first(where: { $0.provider == .kv }))
        #expect(kvGrant.expiresAt == h.clock.start.addingTimeInterval(
            TimeInterval(GrantTTLRange.standard.clamp(requested: nil)) * 3600
        ))

        _ = try await h.kvEnv().get()
        #expect(h.authorizer.callCount == 1)
        #expect(h.source.loads == 1)
        #expect(h.r2Source.loads == 1)
    }

    @Test func firstRequestAsksOnceAndTheSecondReusesTheGrant() async throws {
        let h = KVHarness()
        let first = try await h.kvEnv(keys: ["CF_DNS_TOKEN", "HCLOUD_TOKEN"]).get()
        #expect(first.secrets == [
            "CF_DNS_TOKEN": "cf-secret-value-1",
            "HCLOUD_TOKEN": "hc-secret-value-1",
        ])
        #expect(first.missing.isEmpty)
        #expect(first.sourceName == "cloudflare-demo")
        #expect(first.uid == "kv_7f3a9c")
        #expect(h.authorizer.callCount == 1)
        #expect(h.source.loads == 1)

        let request = try #require(h.authorizer.requests.first)
        #expect(request.opensOwnCredential)
        #expect(request.owner == "cloudflare-demo")
        #expect(request.kvUID == "kv_7f3a9c")
        #expect(request.kvRequestedKeys == ["CF_DNS_TOKEN", "HCLOUD_TOKEN"])
        #expect(request.loginTitleOwner == "KV · cloudflare-demo")
        #expect(request.summary.contains("KV · cloudflare-demo"))
        #expect(
            GrantKey.make(for: BrokerTests.claude, subject: .kv(sourceID: KVFixture.cloudflareID), tier: .login).rendered
                == "kv:7f3a9c00-0000-0000-0000-000000000001|tier:login"
        )

        // Another key set and the uid selector: same source, same grant, no sheet, no keychain read.
        let second = try await h.kvEnv(.uid("kv_7f3a9c"), keys: ["DOCKER_PASSWORD"]).get()
        #expect(second.secrets == ["DOCKER_PASSWORD": "dk-secret-value-1"])
        #expect(h.authorizer.callCount == 1)
        #expect(h.source.loads == 1)

        let grants = await h.broker.snapshot().grants
        #expect(grants.count == 1)
        #expect(grants.first?.provider == .kv)
        #expect(grants.first?.owner == "cloudflare-demo")
    }

    @Test func aMissingKeyReturnsTheNamesAndNoValue() async throws {
        let h = KVHarness()
        let reply = try await h.kvEnv(keys: ["CF_DNS_TOKEN", "NOT_THERE", "ALSO_NOT"]).get()
        #expect(reply.secrets.isEmpty)
        #expect(reply.missing == ["NOT_THERE", "ALSO_NOT"])
        let json = String(decoding: try AgentJSONCoding.encode(reply.json), as: UTF8.self)
        #expect(!json.contains("cf-secret-value-1"))
        #expect(!reply.description.contains("cf-secret-value-1"))
        #expect(!reply.servedSummary.contains("cf-secret-value-1"))
    }

    @Test func sourceNotFoundNamesTheSelectorAndAsksNobody() async {
        let h = KVHarness()
        let byName = await h.kvEnv(.source("nope"))
        #expect(byName.brokerFailure?.code == .notFound)
        #expect(byName.brokerFailure?.message.contains("nope") == true)
        let byUID = await h.kvEnv(.uid("kv_ffffff"))
        #expect(byUID.brokerFailure?.code == .notFound)
        #expect(byUID.brokerFailure?.message.contains("kv_ffffff") == true)
        // Names are exact and case-sensitive.
        let wrongCase = await h.kvEnv(.source("Cloudflare-Demo"))
        #expect(wrongCase.brokerFailure?.code == .notFound)
        #expect(h.authorizer.callCount == 0)
        #expect(h.source.loads == 0)

        let empty = KVHarness(records: [])
        #expect(await empty.kvEnv().brokerFailure?.code == .notFound)
    }

    @Test func anAmbiguousSelectorIsBadRequestAndNeverTheFirstHit() async {
        let twin = KVFixture.record(id: KVFixture.otherID, name: "cloudflare-demo")
        let h = KVHarness(records: [KVFixture.record(), twin])
        let result = await h.kvEnv()
        #expect(result.brokerFailure?.code == .badRequest)
        #expect(result.brokerFailure?.message.contains("cloudflare-demo") == true)
        #expect(h.authorizer.callCount == 0)
        #expect(h.source.loads == 0)
    }

    @Test func replacedFieldsEndTheGrantAndAskAgain() async throws {
        let h = KVHarness()
        _ = try await h.kvEnv().get()
        #expect(h.authorizer.callCount == 1)

        // Settings replaced the fields: new values in the keychain, a newer updatedAt on the record.
        let newFields = ["CF_DNS_TOKEN": "cf-secret-value-2", "OTHER": "o"]
        h.source.setFields(newFields, for: KVFixture.cloudflareID)
        h.records.value = [KVFixture.record(
            fields: newFields,
            updatedAt: KVFixture.created.addingTimeInterval(60)
        )]
        let again = try await h.kvEnv().get()
        #expect(again.secrets == ["CF_DNS_TOKEN": "cf-secret-value-2"])
        #expect(h.authorizer.callCount == 2, "a replaced source must ask again")
        #expect(h.source.loads == 2)
        #expect(await h.broker.snapshot().grants.count == 1)

        // Untouched since: reused.
        _ = try await h.kvEnv().get()
        #expect(h.authorizer.callCount == 2)
    }

    @Test func aRemovedSourceEndsItsGrant() async throws {
        let h = KVHarness()
        _ = try await h.kvEnv().get()
        #expect(await h.broker.snapshot().grants.count == 1)

        h.records.value = []
        let gone = await h.kvEnv()
        #expect(gone.brokerFailure?.code == .notFound)
        #expect(await h.broker.snapshot().grants.isEmpty, "the grant outlived its source")
        #expect(h.authorizer.callCount == 1)
    }

    @Test func aRequestForAnotherSourceDoesNotReuseTheGrant() async throws {
        let other = KVFixture.record(id: KVFixture.otherID, name: "hetzner", fields: ["HCLOUD_TOKEN": "h"])
        let h = KVHarness(records: [KVFixture.record(), other])
        h.source.setFields(["HCLOUD_TOKEN": "h"], for: KVFixture.otherID)
        _ = try await h.kvEnv().get()
        _ = try await h.kvEnv(.source("hetzner"), keys: ["HCLOUD_TOKEN"]).get()
        #expect(h.authorizer.callCount == 2)
        #expect(await h.broker.snapshot().grants.count == 2)
    }

    @Test func removeEndsTheGrantAndSettingsCanEndItExplicitly() async throws {
        let h = KVHarness()
        _ = try await h.kvEnv().get()
        await h.broker.endGrants(forKVSource: KVFixture.cloudflareID)
        #expect(await h.broker.snapshot().grants.isEmpty)
        _ = try await h.kvEnv().get()
        #expect(h.authorizer.callCount == 2)
    }

    @Test func theGrantLifetimeIsTheLoginTTLAndItsEndDropsTheCredential() async throws {
        let h = KVHarness()
        _ = try await h.kvEnv().get()
        let grant = try #require(await h.broker.snapshot().grants.first)
        #expect(grant.ttlHours == GrantTTLRange.standard.clamp(requested: nil))
        #expect(h.authorizer.requests.first?.ttlHours == grant.ttlHours)

        h.clock.advance(seconds: TimeInterval(grant.ttlHours) * 3600 + 1)
        await h.broker.endExpiredGrants()
        #expect(await h.broker.snapshot().grants.isEmpty)
        _ = try await h.kvEnv().get()
        #expect(h.authorizer.callCount == 2)
        #expect(h.source.loads == 2)
    }

    @Test func theHoldDropsItsCredentialWhenTheGrantEnds() throws {
        let credential = try KVCredential(fields: ["K": "v"])
        let hold = KVGrantHold(sourceID: KVFixture.cloudflareID, updatedAt: KVFixture.created, credential: credential)
        #expect(hold.isLive)
        #expect(hold.credential() == credential)
        hold.endGrant()
        #expect(!hold.isLive)
        #expect(hold.credential() == nil)
    }

    @Test func onlyTouchIDOpensASource() async {
        let h = KVHarness(script: .unavailable)
        let result = await h.kvEnv()
        #expect(result.brokerFailure?.code == .noBiometry)
        #expect(await h.broker.snapshot().grants.isEmpty)
        #expect(h.source.loads == 0)
    }

    @Test func aDeniedApprovalLoadsNothing() async {
        let h = KVHarness(script: .deny)
        let result = await h.kvEnv()
        #expect(result.brokerFailure?.code == .denied)
        #expect(h.source.loads == 0)
        #expect(h.audit.records.isEmpty)
    }

    @Test func aSourceReplacedWhileTheSheetIsOpenIsRefused() async {
        // Renamed between the sheet and the load: the owner approved another name.
        let h = KVHarness()
        h.authorizer.onFirstAuthorize = { [records = h.records] in
            records.value = [KVFixture.record(
                name: "renamed",
                updatedAt: KVFixture.created.addingTimeInterval(5)
            )]
        }
        let result = await h.kvEnv()
        #expect(result.brokerFailure?.code == .denied)
        #expect(h.source.loads == 0)
        #expect(await h.broker.snapshot().grants.isEmpty)
    }

    @Test func aBlobThatDisagreesWithTheRecordIsRefused() async {
        let h = KVHarness()
        h.source.setFields(["SOMETHING_ELSE": "x"], for: KVFixture.cloudflareID)
        let result = await h.kvEnv()
        #expect(result.brokerFailure?.code == .denied)
        #expect(await h.broker.snapshot().grants.isEmpty)
    }

    // MARK: Audit

    @Test func auditAndRecentRowsCarryNamesAndNeverAValue() async throws {
        let h = KVHarness()
        _ = try await h.kvEnv(keys: ["CF_DNS_TOKEN", "HCLOUD_TOKEN"]).get()
        _ = try await h.kvEnv(.uid("kv_7f3a9c"), keys: ["DOCKER_PASSWORD", "NOT_THERE"]).get()

        let records = h.audit.records
        #expect(records.count == 2)
        for record in records {
            #expect(record.provider == .kv)
            #expect(record.owner == "cloudflare-demo")
            #expect(record.kvUID == "kv_7f3a9c")
            #expect(record.tokenFingerprint.isEmpty)
            #expect(record.repositories.isEmpty)
            #expect(record.permissions.isEmpty)
        }
        #expect(records[0].kvKeys == ["CF_DNS_TOKEN", "HCLOUD_TOKEN"])
        #expect(records[0].authorizedNow)
        #expect(records[1].kvKeys == ["DOCKER_PASSWORD", "NOT_THERE"])
        #expect(!records[1].authorizedNow)

        let line = UnifiedLogAuditSink.message(for: records[0])
        #expect(line.hasPrefix("kv_env served: "))
        #expect(line.contains("source=\"cloudflare-demo\""))
        #expect(line.contains("uid=kv_7f3a9c"))
        #expect(line.contains("keys=CF_DNS_TOKEN,HCLOUD_TOKEN"))
        #expect(!line.contains("token_sha256"))

        let snapshot = await h.broker.snapshot()
        var everything = ""
        for record in records {
            everything += UnifiedLogAuditSink.message(for: record) + String(describing: record)
        }
        for row in snapshot.recentRequests {
            #expect(row.op == AgentOp.kvEnv)
            everything += String(describing: row)
        }
        everything += String(describing: snapshot.grants)
        for value in KVFixture.cloudflareFields.values {
            #expect(!everything.contains(value), "a secret value reached audit or the recent rows")
        }
        #expect(snapshot.recentRequests.count == 2)
    }

    @Test func historyMapsKVRowsToTheirOwnOpAndTarget() {
        #expect(HistoryEventMapping.op(forProvider: AuditProvider.kv.rawValue) == AgentOp.kvEnv)
    }
}

// MARK: Handler (relay forwarding: KVMCPRelayTests)

@Suite struct KVEnvHandlerTests {
    @Test func theBrokerHandlerAnswersKvEnvWithTheJSONShape() async throws {
        let h = KVHarness()
        let handler = BrokerRequestHandler(broker: h.broker)
        let response = await handler.handle(
            AgentRequest(
                op: AgentOp.kvEnv,
                args: ValidatedKVEnvArguments(selector: .source("cloudflare-demo"), keys: ["CF_DNS_TOKEN"]).wireArgs,
                reason: "gate425 kv-env"
            ),
            from: BrokerTests.claudePeer
        )
        #expect(response.ok)
        guard case .object(let object)? = response.result else {
            Issue.record("result was not an object")
            return
        }
        #expect(object["source"] == .string("cloudflare-demo"))
        #expect(object["uid"] == .string("kv_7f3a9c"))
        #expect(object["secrets"] == .object(["CF_DNS_TOKEN": .string("cf-secret-value-1")]))
        #expect(object["missing"] == .array([]))
        #expect(h.authorizer.requests.first?.unverifiedReason == "gate425 kv-env")

        let notFound = await handler.handle(
            AgentRequest(op: AgentOp.kvEnv, args: ["source": .string("nope"), "keys": .array([.string("K")])]),
            from: BrokerTests.claudePeer
        )
        #expect(!notFound.ok)
        #expect(notFound.error?.knownCode == .notFound)

        let malformed = await handler.handle(
            AgentRequest(op: AgentOp.kvEnv, args: ["keys": .array([.string("K")])]),
            from: BrokerTests.claudePeer
        )
        #expect(malformed.error?.knownCode == .badRequest)
    }

    @Test func theProcessorDoesNotRejectKvEnvAsUnknown() {
        #expect(AgentOp.rejection(for: AgentRequest(op: AgentOp.kvEnv)) == nil)
    }
}

@Suite struct KVHighRiskTests {
    @Test func aHighRiskSourceReusesApprovalEvenRelayed() async throws {
        let suite = "Gate425Tests.highrisk.kv.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = HighRiskSourceStore(defaults: defaults)
        store.save([KVFixture.cloudflareID])
        let h = KVHarness(highRiskSources: store)

        _ = try await h.kvEnv().get()
        _ = try await h.kvEnv().get()
        _ = try await h.kvEnv(host: "mac-relay-1", relayName: "Laptop").get()
        #expect(h.authorizer.callCount == 1)
        #expect(h.authorizer.requests.allSatisfy { $0.highRiskSource })
        #expect(await h.broker.snapshot().grants.count == 1)
    }
}

/// Here because the KV fixtures are private to this file.
extension HighRiskDurationTests {
    @Test func kvUsesTheHighRiskDuration() async throws {
        let (defaults, suite) = try Self.defaults("kv")
        defer { defaults.removePersistentDomain(forName: suite) }
        let h = KVHarness(
            highRiskSources: Self.marked([KVFixture.cloudflareID], defaults), highRiskSeconds: 1_800
        )

        _ = try await h.kvEnv().get()

        let grant = try #require(await h.broker.snapshot().grants.first)
        #expect(grant.expiresAt == h.clock.start.addingTimeInterval(1_800))
    }

    @Test(arguments: [(900, 900), (7_200, 1_800)])
    func aHighRiskGroupNeverLengthensAMember(window: Int, served: Int) async throws {
        let (defaults, suite) = try Self.defaults("group")
        defer { defaults.removePersistentDomain(forName: suite) }
        let kv = KVFixture.record()
        let profileID = UUID(uuidString: "33333333-3333-5555-6666-777777777777")!
        let profile = R2ProfileRecord(
            id: profileID, alias: "archive", keychainAccount: R2ProfileRecord.keychainAccount(for: profileID),
            importedAt: KVFixture.created.addingTimeInterval(0.375)
        )
        let store = Self.marked([kv.id, profile.id], defaults)
        let groups = SourceGroupSettingsStore(defaults: defaults)
        groups.enabled = true
        #expect(groups.save([SourceGroup(label: "prod", risk: .highRisk, sourceIDs: [kv.id, profile.id])]))
        let h = KVHarness(
            records: [kv], highRiskSources: store, sourceGroupSettings: groups,
            r2Profiles: [profile], r2Seconds: window, highRiskSeconds: 1_800
        )
        h.r2Source.setInvalidateOnLoad(false)

        _ = try await h.kvEnv().get()

        let grants = await h.broker.snapshot().grants
        #expect(grants.count == 2)
        let kvGrant = try #require(grants.first(where: { $0.provider == .kv }))
        #expect(kvGrant.expiresAt == h.clock.start.addingTimeInterval(1_800))
        let awsGrant = try #require(grants.first(where: { $0.provider == .r2 }))
        #expect(awsGrant.expiresAt == h.clock.start.addingTimeInterval(TimeInterval(served)))
    }
}

#if DEBUG
/// The UI-test stub authorizer end to end through the Broker: the approval panel's Allow and Deny
/// decide a high-risk `kv_env` request with no Touch ID (the stub exists for the Tart guest).
@Suite struct KVHighRiskStubAuthorizerTests {
    private static func harness(gate: ApprovalStartGate, defaults: UserDefaults) -> KVHarness {
        let store = HighRiskSourceStore(defaults: defaults)
        store.save([KVFixture.cloudflareID])
        return KVHarness(highRiskSources: store, brokerAuthorizer: GateOnlyAuthorizer(gate: gate))
    }

    private static func pendingID(_ broker: Broker) async -> UUID? {
        for _ in 0..<100 {
            if let id = await broker.snapshot().pendingAuthorizations.first?.id { return id }
            try? await Task.sleep(for: .milliseconds(20))
        }
        return nil
    }

    @Test func denyFromThePanelRefusesTheRequestAndShowsTheCaution() async throws {
        let suite = "Gate425Tests.highrisk.stub.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let h = Self.harness(gate: ApprovalStartGate(), defaults: defaults)
        let request = Task { await h.kvEnv() }
        let id = try #require(await Self.pendingID(h.broker))
        let pending = await h.broker.snapshot().pendingAuthorizations
        #expect(pending.first?.request.highRiskSource == true)
        await h.broker.denyAuthorization(id: id)
        let failure = try #require(await request.value.brokerFailure)
        #expect(failure.code != .noBiometry)
        #expect(h.source.loads == 0)
    }

    @Test func allowFromThePanelServesTheSecretAndLeavesAReusableHighRiskGrant() async throws {
        let suite = "Gate425Tests.highrisk.stub.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let gate = ApprovalStartGate()
        let h = Self.harness(gate: gate, defaults: defaults)
        let request = Task { await h.kvEnv() }
        let id = try #require(await Self.pendingID(h.broker))
        gate.allow(id)
        _ = try await request.value.get()
        let first = await h.broker.snapshot()
        #expect(first.grants.count == 1)
        #expect(first.grants.first?.provider == .kv)
        #expect(first.pendingAuthorizations.isEmpty)
        _ = try await h.kvEnv().get()
        let reused = await h.broker.snapshot()
        #expect(reused.grants.count == 1)
        #expect(reused.pendingAuthorizations.isEmpty)
        #expect(h.source.loads == 1)
    }
}
#endif
