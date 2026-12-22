import Foundation
import SQLite3
import Testing
@testable import Gate425

/// Local SQLite history store: insert/read, TTL purge, reopen, closed sink safety.
struct HistoryStoreTests {
    @Test func rowsOfAnUnknownProviderStayInTheFileAndAreNotReturned() async throws {
        let clock = FixedHistoryClock(instant: Date(timeIntervalSince1970: 1_700_000_000))
        let directory = try tempDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("history-v4.sqlite")
        var handle: OpaquePointer?
        #expect(sqlite3_open(file.path, &handle) == SQLITE_OK)
        let db = try #require(handle)
        let v4 = """
            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                client_product TEXT NOT NULL,
                client_name TEXT NOT NULL,
                agent_pid INTEGER,
                process_chain TEXT NOT NULL,
                reason TEXT,
                owner TEXT NOT NULL,
                repositories TEXT NOT NULL,
                permissions TEXT NOT NULL,
                grant_id TEXT,
                authorized_now INTEGER NOT NULL,
                token_expires_at INTEGER NOT NULL,
                token_fingerprint TEXT NOT NULL,
                cached INTEGER NOT NULL,
                host TEXT,
                relay_name TEXT,
                provider TEXT NOT NULL DEFAULT 'github',
                outcome TEXT NOT NULL DEFAULT 'served',
                error_code TEXT
            );
            CREATE INDEX events_expires_at ON events(expires_at);
            PRAGMA user_version = 4;
            INSERT INTO events (
                at, expires_at, client_product, client_name, process_chain, owner,
                repositories, permissions, authorized_now, token_expires_at, token_fingerprint,
                cached, provider
            ) VALUES (
                1700000000, 1702592000, 'claude', 'Claude', 'chain', 'sandbox',
                '[]', '{}', 0, 1700003600, 'legacyfingerprint', 1, 'wallet'
            ), (
                1700000000, 1702592000, 'claude', 'Claude', 'chain', 'octo',
                '[]', '{}', 0, 1700003600, 'kept', 0, 'github'
            );
            """
        #expect(sqlite3_exec(db, v4, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(db)

        let store = HistoryStore(fileURL: file, clock: clock)
        #expect(await store.open())
        let rows = await store.fetchAll()
        await store.close()
        #expect(rows.map(\.owner) == ["octo"])
        #expect(rows.map(\.provider) == [AuditProvider.github.rawValue])

        var check: OpaquePointer?
        #expect(sqlite3_open_v2(file.path, &check, SQLITE_OPEN_READONLY, nil) == SQLITE_OK)
        let reader = try #require(check)
        defer { sqlite3_close(reader) }
        var statement: OpaquePointer?
        #expect(sqlite3_prepare_v2(reader, "SELECT COUNT(*) FROM events WHERE provider = 'wallet';", -1, &statement, nil) == SQLITE_OK)
        defer { sqlite3_finalize(statement) }
        #expect(sqlite3_step(statement) == SQLITE_ROW)
        #expect(sqlite3_column_int(statement, 0) == 1)
    }

    @Test func insertThenReadBack() async throws {
        let clock = FixedHistoryClock(instant: Date(timeIntervalSince1970: 1_700_000_000))
        let store = try await makeStore(clock: clock)
        defer { Task { await store.close() } }

        let record = sampleRecord(time: clock.now(), grantID: UUID(), fingerprint: "aabbccddeeff")
        await store.insert(record)

        let rows = await store.fetchAll()
        #expect(rows.count == 1)
        let row = try #require(rows.first)
        #expect(row.clientProduct == record.clientProduct)
        #expect(row.clientName == record.clientName)
        #expect(row.agentPID == record.agentPID)
        #expect(row.processChain == record.processChain)
        #expect(row.reason == record.reason)
        #expect(row.owner == record.owner)
        #expect(row.repositories == record.repositories)
        #expect(row.permissions == record.permissions)
        #expect(row.grantID == record.grantID)
        #expect(row.authorizedNow == record.authorizedNow)
        #expect(row.tokenFingerprint == record.tokenFingerprint)
        #expect(row.cached == record.cached)
        #expect(row.outcome == HistoryOutcome.served.rawValue)
        #expect(row.errorCode == nil)
        #expect(Int64(row.at.timeIntervalSince1970) == Int64(record.time.timeIntervalSince1970))
        #expect(
            Int64(row.expiresAt.timeIntervalSince1970)
                == Int64(record.time.timeIntervalSince1970) + HistoryStore.retentionSeconds
        )
        #expect(
            Int64(row.tokenExpiresAt.timeIntervalSince1970)
                == Int64(record.tokenExpiresAt.timeIntervalSince1970)
        )
    }

    @Test func infisicalLocationsRoundTripForServesAndRefusals() async throws {
        let clock = FixedHistoryClock(instant: Date(timeIntervalSince1970: 1_700_000_000))
        let store = try await makeStore(clock: clock)
        defer { Task { await store.close() } }
        let location = InfisicalSecretLocation(
            projectID: "test-project", environment: "prod", secretPath: "/app", secretName: "API_KEY"
        )
        let grant = UUID()
        await store.insert(sampleRecord(
            time: clock.now(), grantID: grant, fingerprint: "fingerprint", provider: .infisical,
            infisicalLocations: [location]
        ))
        await store.insertRefusal(HistoryRefusalRecord(
            time: clock.now(), clientProduct: "unknown", clientName: "test", agentPID: nil,
            processChain: "ansible → gate425", reason: nil, owner: "test", repositories: [], permissions: [:],
            grantID: nil, host: nil, relayName: nil, provider: .infisical,
            outcome: HistoryOutcome.denied.rawValue, errorCode: AgentErrorCode.policyDenied.rawValue,
            infisicalLocations: [location]
        ))
        await store.insert(sampleRecord(
            time: clock.now(), grantID: grant, fingerprint: "legacy-token", provider: .infisical
        ))
        let requests = await store.fetchAll().map { HistoryEventMapping.recentGateRequest(from: $0) }
        #expect(requests.map(\.op) == [AgentOp.infisicalToken, AgentOp.infisicalSecrets, AgentOp.infisicalSecrets])
        #expect(requests.map(\.infisicalLocations) == [[], [location], [location]])
        #expect(requests[1].errorCode == AgentErrorCode.policyDenied.rawValue)
    }

    @Test func purgeRemovesExpiredAndKeepsFresh() async throws {
        let start = Date(timeIntervalSince1970: 1_700_000_000)
        let clock = FixedHistoryClock(instant: start)
        let store = try await makeStore(clock: clock)
        defer { Task { await store.close() } }

        let expiredGrant = UUID()
        let freshGrant = UUID()
        await store.insert(sampleRecord(time: start, grantID: expiredGrant, fingerprint: "111111111111"))

        // Advance past the expired row's expires_at; insert a fresh row at the new instant.
        clock.instant = start.addingTimeInterval(TimeInterval(HistoryStore.retentionSeconds + 1))
        await store.insert(sampleRecord(time: clock.now(), grantID: freshGrant, fingerprint: "222222222222"))
        await store.purgeExpired()

        let rows = await store.fetchAll()
        #expect(rows.count == 1)
        #expect(rows.first?.grantID == freshGrant)
        #expect(rows.first?.tokenFingerprint == "222222222222")
    }

    @Test func reopenKeepsRowsAndSchemaVersion() async throws {
        let clock = FixedHistoryClock(instant: Date(timeIntervalSince1970: 1_700_100_000))
        let directory = try tempDirectory()
        let fileURL = directory.appendingPathComponent("history.sqlite")
        let grantID = UUID()

        do {
            let store = HistoryStore(fileURL: fileURL, clock: clock)
            #expect(await store.open())
            await store.insert(sampleRecord(time: clock.now(), grantID: grantID, fingerprint: "333333333333"))
            #expect(await store.userVersion() == HistoryStore.schemaVersion)
            await store.close()
        }

        let reopened = HistoryStore(fileURL: fileURL, clock: clock)
        #expect(await reopened.open())
        #expect(await reopened.userVersion() == HistoryStore.schemaVersion)
        let rows = await reopened.fetchAll()
        #expect(rows.count == 1)
        #expect(rows.first?.grantID == grantID)
        await reopened.close()
    }

    @Test func hostRoundTrips() async throws {
        let clock = FixedHistoryClock(instant: Date(timeIntervalSince1970: 1_700_300_000))
        let store = try await makeStore(clock: clock)
        defer { Task { await store.close() } }

        let relayID = UUID().uuidString
        let withHost = sampleRecord(
            time: clock.now(), grantID: UUID(), fingerprint: "hosthosthost",
            host: relayID, relayName: "mini.local"
        )
        let withoutHost = sampleRecord(
            time: clock.now(), grantID: UUID(), fingerprint: "nilhostnilho"
        )
        await store.insert(withHost)
        await store.insert(withoutHost)

        let rows = await store.fetchAll()
        #expect(rows.count == 2)
        let hosted = try #require(rows.first { $0.tokenFingerprint == "hosthosthost" })
        #expect(hosted.host == relayID)
        #expect(hosted.relayName == "mini.local")
        let local = try #require(rows.first { $0.tokenFingerprint == "nilhostnilho" })
        #expect(local.host == nil)
        #expect(local.relayName == nil)
        #expect(local.provider == AuditProvider.github.rawValue)
        #expect(await store.userVersion() == HistoryStore.schemaVersion)
        #expect(HistoryStore.schemaVersion == 6)
    }

    /// A real v1 file (user_version=1, no host column) migrates: rows kept, insert with host works.
    @Test func migratesRealV1FileAddsHostColumn() async throws {
        let clock = FixedHistoryClock(instant: Date(timeIntervalSince1970: 1_700_400_000))
        let directory = try tempDirectory()
        let fileURL = directory.appendingPathComponent("history-v1.sqlite")
        let oldGrant = UUID()

        // Build a v1 database with the older schema (no host / relay_name).
        var handle: OpaquePointer?
        #expect(sqlite3_open_v2(
            fileURL.path, &handle,
            SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX,
            nil
        ) == SQLITE_OK)
        let db = try #require(handle)
        let v1 = """
            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                client_product TEXT NOT NULL,
                client_name TEXT NOT NULL,
                agent_pid INTEGER,
                process_chain TEXT NOT NULL,
                reason TEXT,
                owner TEXT NOT NULL,
                repositories TEXT NOT NULL,
                permissions TEXT NOT NULL,
                grant_id TEXT NOT NULL,
                authorized_now INTEGER NOT NULL,
                token_expires_at INTEGER NOT NULL,
                token_fingerprint TEXT NOT NULL,
                cached INTEGER NOT NULL
            );
            CREATE INDEX events_expires_at ON events(expires_at);
            PRAGMA user_version = 1;
            INSERT INTO events (
                at, expires_at, client_product, client_name, agent_pid, process_chain, reason,
                owner, repositories, permissions, grant_id, authorized_now, token_expires_at,
                token_fingerprint, cached
            ) VALUES (
                1700400000, 1702992000, 'claude', 'Claude', 1, 'chain', NULL,
                'globex', '["gate425"]', '{"contents":"read"}', '\(oldGrant.uuidString)', 1,
                1700403600, 'oldfingerprint', 0
            );
            """
        #expect(sqlite3_exec(db, v1, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(db)

        let store = HistoryStore(fileURL: fileURL, clock: clock)
        #expect(await store.open())
        #expect(await store.userVersion() == HistoryStore.schemaVersion)
        let kept = await store.fetchAll()
        #expect(kept.count == 1)
        #expect(kept.first?.grantID == oldGrant)
        #expect(kept.first?.host == nil)
        #expect(kept.first?.provider == AuditProvider.github.rawValue)
        #expect(kept.first?.outcome == HistoryOutcome.served.rawValue)

        let relayID = UUID().uuidString
        await store.insert(sampleRecord(
            time: clock.now(), grantID: UUID(), fingerprint: "aftermigrate01",
            host: relayID, relayName: "mini"
        ))
        let rows = await store.fetchAll()
        #expect(rows.count == 2)
        let migrated = try #require(rows.first { $0.tokenFingerprint == "aftermigrate01" })
        #expect(migrated.host == relayID)
        #expect(migrated.relayName == "mini")
        #expect(migrated.provider == AuditProvider.github.rawValue)
        await store.close()
    }

    /// A v2 file (host + relay_name, no provider, user_version 2) gains `provider` and keeps the row.
    @Test func migratesRealV2FileAddsProviderColumn() async throws {
        let clock = FixedHistoryClock(instant: Date(timeIntervalSince1970: 1_700_500_000))
        let directory = try tempDirectory()
        let fileURL = directory.appendingPathComponent("history-v2.sqlite")
        let oldGrant = UUID()

        var handle: OpaquePointer?
        #expect(sqlite3_open_v2(
            fileURL.path, &handle,
            SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX,
            nil
        ) == SQLITE_OK)
        let db = try #require(handle)
        let v2 = """
            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                client_product TEXT NOT NULL,
                client_name TEXT NOT NULL,
                agent_pid INTEGER,
                process_chain TEXT NOT NULL,
                reason TEXT,
                owner TEXT NOT NULL,
                repositories TEXT NOT NULL,
                permissions TEXT NOT NULL,
                grant_id TEXT NOT NULL,
                authorized_now INTEGER NOT NULL,
                token_expires_at INTEGER NOT NULL,
                token_fingerprint TEXT NOT NULL,
                cached INTEGER NOT NULL,
                host TEXT,
                relay_name TEXT
            );
            CREATE INDEX events_expires_at ON events(expires_at);
            PRAGMA user_version = 2;
            INSERT INTO events (
                at, expires_at, client_product, client_name, agent_pid, process_chain, reason,
                owner, repositories, permissions, grant_id, authorized_now, token_expires_at,
                token_fingerprint, cached, host, relay_name
            ) VALUES (
                1700500000, 1703092000, 'claude', 'Claude', 1, 'chain', NULL,
                'globex', '["gate425"]', '{"contents":"read"}', '\(oldGrant.uuidString)', 1,
                1700503600, 'v2fingerprint1', 0, 'relay-id', 'mini'
            );
            """
        #expect(sqlite3_exec(db, v2, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(db)

        let store = HistoryStore(fileURL: fileURL, clock: clock)
        #expect(await store.open())
        #expect(await store.userVersion() == HistoryStore.schemaVersion)
        let kept = await store.fetchAll()
        #expect(kept.count == 1)
        #expect(kept.first?.grantID == oldGrant)
        #expect(kept.first?.host == "relay-id")
        #expect(kept.first?.relayName == "mini")
        #expect(kept.first?.provider == "github")
        #expect(kept.first?.outcome == HistoryOutcome.served.rawValue)

        await store.insert(sampleRecord(
            time: clock.now(), grantID: UUID(), fingerprint: "v3infisical01",
            provider: .infisical
        ))
        let rows = await store.fetchAll()
        #expect(rows.count == 2)
        let inserted = try #require(rows.first { $0.tokenFingerprint == "v3infisical01" })
        #expect(inserted.provider == AuditProvider.infisical.rawValue)

        await store.insert(sampleRecord(
            time: clock.now(), grantID: UUID(), fingerprint: "v3kubernetes01",
            provider: .kubernetes
        ))
        let withKubernetes = await store.fetchAll()
        #expect(withKubernetes.count == 3)
        let kubernetesRow = try #require(withKubernetes.first { $0.tokenFingerprint == "v3kubernetes01" })
        #expect(kubernetesRow.provider == AuditProvider.kubernetes.rawValue)
        await store.close()
    }

    /// On-disk files may name the PK `rowid` instead of `id`; rebuild must not SELECT `id`.
    @Test func migratesV3FileWithRowidPrimaryKey() async throws {
        let clock = FixedHistoryClock(instant: Date(timeIntervalSince1970: 1_700_650_000))
        let directory = try tempDirectory()
        let fileURL = directory.appendingPathComponent("history-v3-rowid.sqlite")
        let oldGrant = UUID()

        var handle: OpaquePointer?
        #expect(sqlite3_open_v2(
            fileURL.path, &handle,
            SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX,
            nil
        ) == SQLITE_OK)
        let db = try #require(handle)
        let v3 = """
            CREATE TABLE events (
                rowid INTEGER PRIMARY KEY AUTOINCREMENT,
                at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                client_product TEXT NOT NULL,
                client_name TEXT NOT NULL,
                agent_pid INTEGER,
                process_chain TEXT NOT NULL,
                reason TEXT,
                owner TEXT NOT NULL,
                repositories TEXT NOT NULL,
                permissions TEXT NOT NULL,
                grant_id TEXT NOT NULL,
                authorized_now INTEGER NOT NULL,
                token_expires_at INTEGER NOT NULL,
                token_fingerprint TEXT NOT NULL,
                cached INTEGER NOT NULL,
                host TEXT,
                relay_name TEXT,
                provider TEXT NOT NULL DEFAULT 'github'
            );
            CREATE INDEX events_expires_at ON events(expires_at);
            PRAGMA user_version = 3;
            INSERT INTO events (
                at, expires_at, client_product, client_name, agent_pid, process_chain, reason,
                owner, repositories, permissions, grant_id, authorized_now, token_expires_at,
                token_fingerprint, cached, host, relay_name, provider
            ) VALUES (
                1700650000, 1703242000, 'claude', 'Claude', 1, 'chain', NULL,
                'globex', '["gate425"]', '{"contents":"read"}', '\(oldGrant.uuidString)', 1,
                1700653600, 'rowidfingerprint', 0, NULL, NULL, 'github'
            );
            """
        #expect(sqlite3_exec(db, v3, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(db)

        let store = HistoryStore(fileURL: fileURL, clock: clock)
        #expect(await store.open())
        #expect(await store.userVersion() == HistoryStore.schemaVersion)
        let kept = await store.fetchAll()
        #expect(kept.count == 1)
        #expect(kept.first?.grantID == oldGrant)
        #expect(kept.first?.outcome == HistoryOutcome.served.rawValue)
        await store.close()
    }

    /// A v3 file (provider present, grant_id NOT NULL, no outcome) migrates: rows kept, outcome=served, null grant_id allowed.
    @Test func migratesRealV3FileAddsOutcomeAndNullableGrantID() async throws {
        let clock = FixedHistoryClock(instant: Date(timeIntervalSince1970: 1_700_600_000))
        let directory = try tempDirectory()
        let fileURL = directory.appendingPathComponent("history-v3.sqlite")
        let oldGrant = UUID()

        var handle: OpaquePointer?
        #expect(sqlite3_open_v2(
            fileURL.path, &handle,
            SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX,
            nil
        ) == SQLITE_OK)
        let db = try #require(handle)
        let v3 = """
            CREATE TABLE events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                client_product TEXT NOT NULL,
                client_name TEXT NOT NULL,
                agent_pid INTEGER,
                process_chain TEXT NOT NULL,
                reason TEXT,
                owner TEXT NOT NULL,
                repositories TEXT NOT NULL,
                permissions TEXT NOT NULL,
                grant_id TEXT NOT NULL,
                authorized_now INTEGER NOT NULL,
                token_expires_at INTEGER NOT NULL,
                token_fingerprint TEXT NOT NULL,
                cached INTEGER NOT NULL,
                host TEXT,
                relay_name TEXT,
                provider TEXT NOT NULL DEFAULT 'github'
            );
            CREATE INDEX events_expires_at ON events(expires_at);
            PRAGMA user_version = 3;
            INSERT INTO events (
                at, expires_at, client_product, client_name, agent_pid, process_chain, reason,
                owner, repositories, permissions, grant_id, authorized_now, token_expires_at,
                token_fingerprint, cached, host, relay_name, provider
            ) VALUES (
                1700600000, 1703192000, 'claude', 'Claude', 1, 'chain', NULL,
                'globex', '["gate425"]', '{"contents":"read"}', '\(oldGrant.uuidString)', 1,
                1700603600, 'v3fingerprint1', 0, NULL, NULL, 'github'
            );
            """
        #expect(sqlite3_exec(db, v3, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(db)

        let store = HistoryStore(fileURL: fileURL, clock: clock)
        #expect(await store.open())
        #expect(await store.userVersion() == HistoryStore.schemaVersion)
        let kept = await store.fetchAll()
        #expect(kept.count == 1)
        #expect(kept.first?.grantID == oldGrant)
        #expect(kept.first?.outcome == HistoryOutcome.served.rawValue)
        #expect(kept.first?.errorCode == nil)

        await store.insertRefusal(
            HistoryRefusalRecord(
                time: clock.now(),
                clientProduct: "claude",
                clientName: "Claude",
                agentPID: 1,
                processChain: "chain",
                reason: "nope",
                owner: "globex",
                repositories: ["blocked"],
                permissions: ["contents": "read"],
                grantID: nil,
                host: nil,
                relayName: nil,
                provider: .github,
                outcome: HistoryOutcome.denied.rawValue,
                errorCode: AgentErrorCode.denied.rawValue
            )
        )
        let rows = await store.fetchAll()
        #expect(rows.count == 2)
        let denied = try #require(rows.first { $0.outcome == HistoryOutcome.denied.rawValue })
        #expect(denied.grantID == nil)
        #expect(denied.errorCode == AgentErrorCode.denied.rawValue)
        await store.close()
    }

    @Test func closedOrBrokenStoreDoesNotThrowIntoCaller() async throws {
        let clock = FixedHistoryClock(instant: Date(timeIntervalSince1970: 1_700_200_000))
        let directory = try tempDirectory()
        // A regular file where the parent directory of history.sqlite must be: open must fail.
        let blocker = directory.appendingPathComponent("not-a-directory")
        try Data([0x00]).write(to: blocker)
        let brokenURL = blocker.appendingPathComponent("history.sqlite")
        let broken = HistoryStore(fileURL: brokenURL, clock: clock)
        #expect(await broken.open() == false)
        #expect(await broken.isOpen == false)

        let sink = HistoryAuditSink(store: broken)
        sink.record(sampleRecord(time: clock.now(), grantID: UUID(), fingerprint: "444444444444"))
        // Give the fire-and-forget Task a turn; it must not escalate.
        try await Task.sleep(nanoseconds: 50_000_000)
        #expect(await broken.fetchAll().isEmpty)

        let closedURL = directory.appendingPathComponent("closed.sqlite")
        let closed = HistoryStore(fileURL: closedURL, clock: clock)
        #expect(await closed.open())
        await closed.close()
        #expect(await closed.isOpen == false)
        let closedSink = HistoryAuditSink(store: closed)
        closedSink.record(sampleRecord(time: clock.now(), grantID: UUID(), fingerprint: "555555555555"))
        try await Task.sleep(nanoseconds: 50_000_000)
        // Lazy open on insert after close: a closed-then-record path reopens; force-broken path stays empty.
        // The contract under test is "does not throw into the caller".
        await closed.insert(sampleRecord(time: clock.now(), grantID: UUID(), fingerprint: "666666666666"))
    }
}

// MARK: - Helpers

private final class FixedHistoryClock: HistoryClock, @unchecked Sendable {
    var instant: Date
    init(instant: Date) { self.instant = instant }
    func now() -> Date { instant }
}

private func tempDirectory() throws -> URL {
    let url = FileManager.default.temporaryDirectory
        .appendingPathComponent("gate425-history-tests-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
}

private func makeStore(clock: any HistoryClock) async throws -> HistoryStore {
    let fileURL = try tempDirectory().appendingPathComponent("history.sqlite")
    let store = HistoryStore(fileURL: fileURL, clock: clock)
    let opened = await store.open()
    #expect(opened)
    return store
}

private func sampleRecord(
    time: Date,
    grantID: UUID,
    fingerprint: String,
    host: String? = nil,
    relayName: String? = nil,
    provider: AuditProvider = .github,
    infisicalLocations: [InfisicalSecretLocation] = []
) -> AuditRecord {
    AuditRecord(
        time: time,
        clientProduct: "claude",
        clientName: "Claude",
        agentPID: 4242,
        processChain: "claude → bash",
        reason: "review PR",
        owner: "acme",
        repositories: ["gate425"],
        permissions: ["contents": "read"],
        grantID: grantID,
        authorizedNow: true,
        tokenExpiresAt: time.addingTimeInterval(3600),
        tokenFingerprint: fingerprint,
        cached: false,
        host: host,
        relayName: relayName,
        provider: provider,
        infisicalLocations: infisicalLocations
    )
}
