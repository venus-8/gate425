import Foundation
import Synchronization
import Testing
@testable import Gate425

/// `infisical_secrets` broker path. Own stub URL protocol; does not run BrokerTests.
@Suite(.serialized)
struct InfisicalSecretsBrokerTests {
    private static let fixtureSecret = "s3cret-fixture-value-never-in-audit"

    @Test func duplicateOutputNamesAreRejectedDuringArgumentValidation() {
        let item: [String: AgentJSON] = [
            "name": .string("db"),
            "secret_name": .string("DATABASE_URL"),
            "project_id": .string("proj-1"),
            "environment": .string("prod"),
            "secret_path": .string("/"),
        ]
        let duplicate = item.merging(["secret_name": .string("OTHER_DATABASE_URL")]) { _, new in new }
        let arguments: [String: AgentJSON] = [
            "identity": .string("prod"),
            "items": .array([.object(item), .object(duplicate)]),
        ]

        #expect(throws: AgentCallError.self) {
            _ = try ValidatedInfisicalSecretsArguments.parse(arguments)
        }
    }

    @Test func allHitsReturnSecretsMap() async throws {
        let api = makeAPIClient { request in
            #expect(request.value(forHTTPHeaderField: "Authorization")?.hasPrefix("Bearer st.fake_") == true)
            #expect(request.url?.host == "app.infisical.com")
            return .json(200, #"{"secret":{"secretValue":"\#(Self.fixtureSecret)"}}"#)
        }
        let h = try makeHarness(api: api)
        let arguments = ValidatedInfisicalSecretsArguments(
            identity: "prod",
            items: [
                InfisicalSecretRequestItem(
                    name: "db",
                    secretName: "DATABASE_URL",
                    projectID: "proj-1",
                    environment: "prod",
                    secretPath: "/"
                ),
                InfisicalSecretRequestItem(
                    name: "api",
                    secretName: "API_KEY",
                    projectID: "proj-1",
                    environment: "prod",
                    secretPath: "/app"
                ),
            ]
        )
        let reply = try await h.broker.infisicalSecrets(
            arguments,
            reason: "gate425 infisical-secrets",
            peer: BrokerTests.claudePeer
        ).get()
        guard case .secrets(let map) = reply.body else {
            Issue.record("expected secrets, got \(reply)")
            return
        }
        #expect(map == ["db": Self.fixtureSecret, "api": Self.fixtureSecret])
        #expect(reply.hitCount == 2)
        #expect(reply.missCount == 0)
        let encoded = String(decoding: try AgentJSONCoding.encode(reply.json), as: UTF8.self)
        #expect(encoded.contains(Self.fixtureSecret))
        let record = try #require(h.audit.records.first)
        let auditText = UnifiedLogAuditSink.message(for: record)
        #expect(auditText.hasPrefix("infisical_secrets served:"))
        #expect(record.infisicalLocations == arguments.items.map(\.location))
        let locations = UnifiedLogAuditSink.infisicalLocationMessages(
            record.infisicalLocations, identity: record.owner, grantID: record.grantID, outcome: "served"
        )
        #expect(locations.count == 2)
        let appLocation = try #require(locations.last)
        #expect(appLocation.contains("\"project_id\":\"proj-1\""))
        #expect(appLocation.contains("\"environment\":\"prod\""))
        #expect(appLocation.contains("\"secret_path\":\"/app\""))
        #expect(appLocation.contains("\"secret_name\":\"API_KEY\""))
        #expect(!locations.contains { $0.contains(Self.fixtureSecret) })
        #expect(!auditText.contains(Self.fixtureSecret))
        let recent = try #require(await h.broker.snapshot().recentRequests.first)
        #expect(recent.op == AgentOp.infisicalSecrets)
        #expect(recent.infisicalLocations == record.infisicalLocations)
        #expect(!recent.target.contains(Self.fixtureSecret))
        #expect(recent.target.contains("hits=2"))
    }

    @Test func markingSourceHighRiskStopsAnInFlightUnrestrictedRead() async throws {
        let started = Mutex(false)
        let resume = DispatchSemaphore(value: 0)
        let api = makeAPIClient { _ in
            started.withLock { $0 = true }
            guard resume.wait(timeout: .now() + 10) == .success else {
                return .json(500, #"{"message":"test timed out"}"#)
            }
            return .json(200, #"{"secret":{"secretValue":"\#(Self.fixtureSecret)"}}"#)
        }
        let suite = "Gate425Tests.highrisk.in-flight.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = HighRiskSourceStore(defaults: defaults)
        let h = try makeHarness(api: api, highRiskSources: store)
        let item = InfisicalSecretRequestItem(
            name: "api", secretName: "API_KEY", projectID: "proj-1", environment: "prod", secretPath: "/app"
        )
        let read = Task {
            await h.broker.infisicalSecrets(
                .init(identity: "prod", items: [item]), reason: nil, peer: BrokerTests.claudePeer
            )
        }
        do {
            try await eventually { started.withLock { $0 } }
        } catch {
            resume.signal()
            _ = await read.value
            throw error
        }
        let ids = await h.broker.setSourceHighRisk(BrokerTests.identityA, highRisk: true)
        resume.signal()
        #expect(ids.contains(BrokerTests.identityA))
        #expect(await read.value.failure?.code == .denied)
        #expect(h.audit.records.isEmpty)
        let recent = try #require(await h.broker.snapshot().recentRequests.first)
        #expect(recent.infisicalLocations == [item.location])
    }

    @Test func aHighRiskIdentityReusesApprovalOnEveryRead() async throws {
        let api = makeAPIClient { _ in
            .json(200, #"{"secret":{"secretValue":"\#(Self.fixtureSecret)"}}"#)
        }
        let suite = "Gate425Tests.highrisk.infisical-secrets.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let store = HighRiskSourceStore(defaults: defaults)
        store.save([BrokerTests.identityA])
        let h = try makeHarness(api: api, highRiskSources: store)
        let item = InfisicalSecretRequestItem(
            name: "api", secretName: "API_KEY", projectID: "proj-1", environment: "prod", secretPath: "/app"
        )
        for _ in 0..<2 {
            let reply = await h.broker.infisicalSecrets(
                .init(identity: "prod", items: [item]), reason: nil, peer: BrokerTests.claudePeer
            )
            #expect(reply.failure == nil)
        }
        #expect(h.authorizer.callCount == 1)
    }

    @Test func oneMissReturnsOnlyMissingAndDropsSuccessfulValues() async throws {
        let api = makeAPIClient { request in
            if request.url?.path.hasSuffix("/GOOD") == true {
                return .json(200, #"{"secret":{"secretValue":"\#(Self.fixtureSecret)"}}"#)
            }
            return .json(404, #"{"message":"Secret not found"}"#)
        }
        let h = try makeHarness(api: api)
        let arguments = ValidatedInfisicalSecretsArguments(
            identity: "prod",
            items: [
                InfisicalSecretRequestItem(
                    name: "ok",
                    secretName: "GOOD",
                    projectID: "proj-1",
                    environment: "prod",
                    secretPath: "/"
                ),
                InfisicalSecretRequestItem(
                    name: "bad",
                    secretName: "BAD",
                    projectID: "proj-1",
                    environment: "prod",
                    secretPath: "/"
                ),
            ]
        )
        let reply = try await h.broker.infisicalSecrets(
            arguments,
            reason: "gate425 infisical-secrets",
            peer: BrokerTests.claudePeer
        ).get()
        guard case .missing(let misses) = reply.body else {
            Issue.record("expected missing, got \(reply)")
            return
        }
        #expect(misses.count == 1)
        #expect(misses[0].item.name == "bad")
        #expect(misses[0].message == "Secret not found")
        #expect(reply.hitCount == 1)
        #expect(reply.missCount == 1)
        let encoded = String(decoding: try AgentJSONCoding.encode(reply.json), as: UTF8.self)
        #expect(!encoded.contains(Self.fixtureSecret))
        #expect(encoded.contains("\"missing\""))
        #expect(!encoded.contains("\"secrets\""))
        let auditText = UnifiedLogAuditSink.message(for: try #require(h.audit.records.first))
        #expect(!auditText.contains(Self.fixtureSecret))
    }

    @Test func restrictedGrantChecksEveryLocationAndKeepsTheTokenInternal() async throws {
        let requests = Mutex(0)
        let api = makeAPIClient { request in
            requests.withLock { $0 += 1 }
            let query = URLComponents(url: request.url!, resolvingAgainstBaseURL: false)?.queryItems ?? []
            #expect(query.contains(URLQueryItem(name: "includeImports", value: "false")))
            #expect(query.contains(URLQueryItem(name: "expandSecretReferences", value: "false")))
            #expect(request.url?.query()?.contains("secretPath=/app%2Bshared") == true)
            return .json(200, #"{"secret":{"secretValue":"\#(Self.fixtureSecret)"}}"#)
        }
        let allowed = InfisicalSecretRequestItem(
            name: "application_alias", secretName: "TOKEN", projectID: "one", environment: "prod", secretPath: "/app+shared"
        )
        let differentLocations = [
            InfisicalSecretRequestItem(name: "wrong_project", secretName: "TOKEN", projectID: "two", environment: "prod", secretPath: "/app+shared"),
            InfisicalSecretRequestItem(name: "wrong_env", secretName: "TOKEN", projectID: "one", environment: "dev", secretPath: "/app+shared"),
            InfisicalSecretRequestItem(name: "wrong_path", secretName: "TOKEN", projectID: "one", environment: "prod", secretPath: "/app"),
            InfisicalSecretRequestItem(name: "wrong_key", secretName: "ANOTHER_TOKEN", projectID: "one", environment: "prod", secretPath: "/app+shared"),
        ]
        let h = try makeHarness(api: api, allowedSecrets: [allowed.location])
        let peer = BrokerTests.claudePeer
        let relay = "relay-test"
        let mixedResult = await h.broker.infisicalSecrets(
            .init(identity: "prod", items: [allowed, differentLocations[0]]),
            reason: nil, peer: peer, host: relay
        )
        #expect(mixedResult.failure?.code == .policyDenied)
        #expect(requests.withLock { $0 } == 0)
        #expect(h.infisicalMinters.issuedCount == 0)
        #expect(h.audit.records.isEmpty)

        let reply = try await h.broker.infisicalSecrets(
            .init(identity: "prod", items: [allowed]),
            reason: nil, peer: peer, host: relay
        ).get()
        #expect(reply.body == .secrets(["application_alias": Self.fixtureSecret]))

        for item in differentLocations {
            let denied = await h.broker.infisicalSecrets(
                .init(identity: "prod", items: [item]),
                reason: nil, peer: peer, host: relay
            )
            #expect(denied.failure?.code == .policyDenied)
        }
        let deniedToken = await h.broker.infisicalToken(
            .init(identity: "prod", ttlSeconds: nil),
            reason: nil, peer: peer, host: relay
        )
        #expect(deniedToken.failure?.code == .policyDenied)
        #expect(requests.withLock { $0 } == 1)
        #expect(h.infisicalMinters.issuedCount == 1)
        #expect(h.audit.records.count == 1)
    }

    @Test func infisicalRulesCompareExactUnicodeBytes() {
        let composed = InfisicalSecretLocation(projectID: "p", environment: "prod", secretPath: "/caf\u{e9}", secretName: "KEY")
        let decomposed = InfisicalSecretLocation(projectID: "p", environment: "prod", secretPath: "/cafe\u{301}", secretName: "KEY")
        #expect(!Set([composed]).contains(decomposed))
    }

    // MARK: - Stub

    private enum StubReply: Sendable {
        case json(Int, String)

        var status: Int {
            switch self {
            case .json(let status, _): status
            }
        }

        var data: Data {
            switch self {
            case .json(_, let body): Data(body.utf8)
            }
        }
    }

    private final class SecretsStubURLProtocol: URLProtocol, @unchecked Sendable {
        private struct State: Sendable {
            var handler: @Sendable (URLRequest) -> StubReply
        }

        private static let state = Mutex(State(handler: { _ in .json(500, #"{"message":"unset"}"#) }))

        static func setHandler(_ next: @escaping @Sendable (URLRequest) -> StubReply) {
            state.withLock { $0.handler = next }
        }

        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

        override func startLoading() {
            let reply = Self.state.withLock { $0.handler(request) }
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: reply.status,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": "application/json"]
            )!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: reply.data)
            client?.urlProtocolDidFinishLoading(self)
        }

        override func stopLoading() {}
    }

    private func makeAPIClient(
        _ handler: @escaping @Sendable (URLRequest) -> StubReply
    ) -> InfisicalAPIClient {
        SecretsStubURLProtocol.setHandler(handler)
        let session = InfisicalAPIClient.makeSession(protocolClasses: [SecretsStubURLProtocol.self])
        return InfisicalAPIClient(session: session, clock: SystemGitHubClock())
    }

    /// Record `displayHost` must equal the credential host string issue compares.
    private func makeHarness(
        api: InfisicalAPIClient,
        allowedSecrets: [InfisicalSecretLocation]? = nil,
        highRiskSources: HighRiskSourceStore = HighRiskSourceStore()
    ) throws -> BrokerHarness {
        let displayHost = "https://app.infisical.com"
        let host = try InfisicalHost.parse(displayHost)
        var secret = Data("client-secret-value".utf8)
        let credential = try InfisicalCredential(
            host: host,
            clientId: "client-id",
            clientSecret: SecretBytes.consuming(&secret),
            organizationSlug: nil,
            alias: "prod",
            allowedSecrets: allowedSecrets
        )
        let source = FakeInfisicalSecretSource()
        source.pin(credential)
        source.setInvalidateOnLoad(false)
        let record = BrokerTests.identityRecord(
            BrokerTests.identityA,
            alias: "prod",
            displayHost: displayHost
        )
        return BrokerHarness(
            identities: { @Sendable in [record] },
            infisicalSource: source,
            infisicalAPI: api,
            highRiskSources: highRiskSources
        )
    }
}

private extension Result {
    var failure: Failure? {
        if case .failure(let failure) = self { return failure }
        return nil
    }
}
