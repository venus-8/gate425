import Foundation
import SQLite3
import os

/// Local SQLite history of token ops. Served rows arrive via ``HistoryAuditSink``;
/// refusals via ``StoreHistoryRefusalSink``. File lives under Application Support
/// (`gate425/history.sqlite`); in the sandbox that is the app container. Each row carries
/// `expires_at`; there is no native SQLite TTL. Retention is 30 days.
actor HistoryStore {
    /// Seconds a row stays after `at`. One constant for the product.
    static let retentionSeconds: Int64 = 30 * 24 * 60 * 60
    /// `PRAGMA user_version` for the schema in this binary. v2 adds nullable `host`.
    /// v3 adds `provider`, default `github` so rows written before v3 stay GitHub.
    /// v4 adds `outcome` / `error_code` and nullable `grant_id` for refusals.
    /// v6 adds nullable `infisical_locations` for named secret reads.
    static let schemaVersion: Int32 = 6

    private let fileURL: URL
    private let clock: any HistoryClock
    private var db: OpaquePointer?
    private static let logger = Logger(subsystem: "app.gate425", category: "history")

    /// Application Support/`gate425`/`history.sqlite` via `FileManager` (sandbox container).
    static func defaultFileURL(
        fileManager: FileManager = .default
    ) throws -> URL {
        let support = try fileManager.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        let directory = support.appendingPathComponent("gate425", isDirectory: true)
        try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory.appendingPathComponent("history.sqlite", isDirectory: false)
    }

    init(fileURL: URL, clock: any HistoryClock) {
        self.fileURL = fileURL
        self.clock = clock
    }

    /// Opens (or creates) the database, applies the schema, purges expired rows.
    /// Returns `false` on any failure; the handle stays nil and callers treat the store as closed.
    @discardableResult
    func open() -> Bool {
        if db != nil { return true }
        let directory = fileURL.deletingLastPathComponent()
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        } catch {
            Self.logger.error("history open: create directory failed: \(error.localizedDescription, privacy: .public)")
            return false
        }
        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX
        let openStatus = sqlite3_open_v2(fileURL.path, &handle, flags, nil)
        guard openStatus == SQLITE_OK, let handle else {
            let message = handle.map(Self.errorMessage(from:)) ?? "sqlite3_open_v2 \(openStatus)"
            if let handle { sqlite3_close(handle) }
            Self.logger.error("history open failed: \(message, privacy: .public)")
            return false
        }
        db = handle
        guard exec("PRAGMA journal_mode=WAL;") else {
            close()
            return false
        }
        guard migrateIfNeeded() else {
            close()
            return false
        }
        purgeExpired()
        return true
    }

    /// Closes the handle. Safe to call when already closed.
    func close() {
        guard let handle = db else { return }
        db = nil
        let status = sqlite3_close(handle)
        if status != SQLITE_OK {
            Self.logger.error("history close: sqlite3_close \(status)")
        }
    }

    /// Whether the sqlite handle is open.
    var isOpen: Bool { db != nil }

    /// Inserts one audit record. Opens lazily when needed. Failures stay inside (logged); never throws.
    func insert(_ record: AuditRecord) {
        if db == nil {
            guard open() else { return }
        }
        guard let db else { return }
        let at = Self.unixSeconds(record.time)
        let expiresAt = at + Self.retentionSeconds
        let repositoriesJSON: String
        let permissionsJSON: String
        let locationsJSON: String?
        do {
            // A KV row has no repositories or permissions: the schema's two JSON columns
            // carry the requested key names and the source uid. Names only, never a value.
            if record.provider == .kv {
                repositoriesJSON = try Self.encodeJSON(record.kvKeys)
                permissionsJSON = try Self.encodeJSON(["uid": record.kvUID ?? ""])
            } else {
                repositoriesJSON = try Self.encodeJSON(record.repositories)
                permissionsJSON = try Self.encodeJSON(record.permissions)
            }
            locationsJSON = record.infisicalLocations.isEmpty ? nil : try Self.encodeJSON(record.infisicalLocations)
        } catch {
            Self.logger.error("history insert: encode failed: \(error.localizedDescription, privacy: .public)")
            return
        }

        let sql = """
            INSERT INTO events (
                at, expires_at, client_product, client_name, agent_pid, process_chain, reason,
                owner, repositories, permissions, grant_id, authorized_now, token_expires_at,
                token_fingerprint, cached, host, relay_name, provider, outcome, error_code,
                infisical_locations
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """
        var statement: OpaquePointer?
        guard prepare(sql, statement: &statement, db: db) else { return }
        defer { sqlite3_finalize(statement) }

        bindInt64(statement, 1, at)
        bindInt64(statement, 2, expiresAt)
        bindText(statement, 3, record.clientProduct)
        bindText(statement, 4, record.clientName)
        if let pid = record.agentPID {
            sqlite3_bind_int(statement, 5, pid)
        } else {
            sqlite3_bind_null(statement, 5)
        }
        bindText(statement, 6, record.processChain)
        if let reason = record.reason {
            bindText(statement, 7, reason)
        } else {
            sqlite3_bind_null(statement, 7)
        }
        bindText(statement, 8, record.owner)
        bindText(statement, 9, repositoriesJSON)
        bindText(statement, 10, permissionsJSON)
        bindText(statement, 11, record.grantID.uuidString)
        sqlite3_bind_int(statement, 12, record.authorizedNow ? 1 : 0)
        bindInt64(statement, 13, Self.unixSeconds(record.tokenExpiresAt))
        bindText(statement, 14, record.tokenFingerprint)
        sqlite3_bind_int(statement, 15, record.cached ? 1 : 0)
        if let host = record.host {
            bindText(statement, 16, host)
        } else {
            sqlite3_bind_null(statement, 16)
        }
        if let relayName = record.relayName {
            bindText(statement, 17, relayName)
        } else {
            sqlite3_bind_null(statement, 17)
        }
        bindText(statement, 18, record.provider.rawValue)
        bindText(statement, 19, HistoryOutcome.served.rawValue)
        sqlite3_bind_null(statement, 20)
        bindOptionalText(statement, 21, locationsJSON)

        let step = sqlite3_step(statement)
        if step != SQLITE_DONE {
            Self.logger.error("history insert failed: \(Self.errorMessage(from: db), privacy: .public)")
        }
    }

    /// Inserts one refusal / failure / timeout row. Opens lazily. Failures stay inside.
    func insertRefusal(_ record: HistoryRefusalRecord) {
        if db == nil {
            guard open() else { return }
        }
        guard let db else { return }
        let at = Self.unixSeconds(record.time)
        let expiresAt = at + Self.retentionSeconds
        let repositoriesJSON: String
        let permissionsJSON: String
        let locationsJSON: String?
        do {
            repositoriesJSON = try Self.encodeJSON(record.repositories)
            permissionsJSON = try Self.encodeJSON(record.permissions)
            locationsJSON = record.infisicalLocations.isEmpty ? nil : try Self.encodeJSON(record.infisicalLocations)
        } catch {
            Self.logger.error("history insertRefusal: encode failed: \(error.localizedDescription, privacy: .public)")
            return
        }

        let sql = """
            INSERT INTO events (
                at, expires_at, client_product, client_name, agent_pid, process_chain, reason,
                owner, repositories, permissions, grant_id, authorized_now, token_expires_at,
                token_fingerprint, cached, host, relay_name, provider, outcome, error_code,
                infisical_locations
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """
        var statement: OpaquePointer?
        guard prepare(sql, statement: &statement, db: db) else { return }
        defer { sqlite3_finalize(statement) }

        bindInt64(statement, 1, at)
        bindInt64(statement, 2, expiresAt)
        bindText(statement, 3, record.clientProduct)
        bindText(statement, 4, record.clientName)
        if let pid = record.agentPID {
            sqlite3_bind_int(statement, 5, pid)
        } else {
            sqlite3_bind_null(statement, 5)
        }
        bindText(statement, 6, record.processChain)
        if let reason = record.reason {
            bindText(statement, 7, reason)
        } else {
            sqlite3_bind_null(statement, 7)
        }
        bindText(statement, 8, record.owner)
        bindText(statement, 9, repositoriesJSON)
        bindText(statement, 10, permissionsJSON)
        if let grantID = record.grantID {
            bindText(statement, 11, grantID.uuidString)
        } else {
            sqlite3_bind_null(statement, 11)
        }
        sqlite3_bind_int(statement, 12, 0)
        // No token on a refusal: store `at` so the NOT NULL column stays valid.
        bindInt64(statement, 13, at)
        bindText(statement, 14, "")
        sqlite3_bind_int(statement, 15, 0)
        if let host = record.host {
            bindText(statement, 16, host)
        } else {
            sqlite3_bind_null(statement, 16)
        }
        if let relayName = record.relayName {
            bindText(statement, 17, relayName)
        } else {
            sqlite3_bind_null(statement, 17)
        }
        bindText(statement, 18, record.provider.rawValue)
        bindText(statement, 19, record.outcome)
        if let errorCode = record.errorCode {
            bindText(statement, 20, errorCode)
        } else {
            sqlite3_bind_null(statement, 20)
        }
        bindOptionalText(statement, 21, locationsJSON)

        let step = sqlite3_step(statement)
        if step != SQLITE_DONE {
            Self.logger.error("history insertRefusal failed: \(Self.errorMessage(from: db), privacy: .public)")
        }
    }

    /// Deletes rows with `expires_at` before the clock's now (unix seconds). No-op when closed.
    func purgeExpired() {
        guard let db else { return }
        let cutoff = Self.unixSeconds(clock.now())
        let sql = "DELETE FROM events WHERE expires_at < ?;"
        var statement: OpaquePointer?
        guard prepare(sql, statement: &statement, db: db) else { return }
        defer { sqlite3_finalize(statement) }
        bindInt64(statement, 1, cutoff)
        let step = sqlite3_step(statement)
        if step != SQLITE_DONE {
            Self.logger.error("history purge failed: \(Self.errorMessage(from: db), privacy: .public)")
        }
    }

    /// `PRAGMA user_version`. `nil` when closed or the pragma fails.
    func userVersion() -> Int32? {
        guard let db else { return nil }
        var statement: OpaquePointer?
        guard prepare("PRAGMA user_version;", statement: &statement, db: db) else { return nil }
        defer { sqlite3_finalize(statement) }
        guard sqlite3_step(statement) == SQLITE_ROW else { return nil }
        return sqlite3_column_int(statement, 0)
    }

    /// All rows newest-first. Empty when closed. History screen loads this off the main actor.
    func fetchAll() -> [HistoryEvent] {
        guard let db else { return [] }
        let sql = """
            SELECT at, expires_at, client_product, client_name, agent_pid, process_chain, reason,
                   owner, repositories, permissions, grant_id, authorized_now, token_expires_at,
                   token_fingerprint, cached, host, relay_name, provider, outcome, error_code,
                   infisical_locations
            FROM events
            WHERE provider IN (\(Self.knownProviderList))
            ORDER BY at DESC, rowid DESC;
            """
        var statement: OpaquePointer?
        guard prepare(sql, statement: &statement, db: db) else { return [] }
        defer { sqlite3_finalize(statement) }

        var rows: [HistoryEvent] = []
        while sqlite3_step(statement) == SQLITE_ROW {
            guard let event = Self.row(from: statement) else { continue }
            rows.append(event)
        }
        return rows
    }

    // MARK: - Schema

    private func migrateIfNeeded() -> Bool {
        guard db != nil else { return false }
        guard let current = userVersion() else { return false }
        if current > Self.schemaVersion {
            Self.logger.error("history schema newer than binary: \(current) > \(Self.schemaVersion)")
            return false
        }
        // Column presence is decided by table_info, not user_version alone: a v0 file that
        // already has the v1 table must still get `host` / `relay_name`.
        if current == Self.schemaVersion,
           columnExists("host"),
           columnExists("relay_name"),
           columnExists("provider"),
           columnExists("outcome"),
           columnExists("error_code"),
           columnExists("infisical_locations"),
           !grantIDIsNotNull() {
            return true
        }

        guard exec("BEGIN IMMEDIATE;") else { return false }
        // Existing tables keep their shape until ALTER / rebuild below.
        let create = """
            CREATE TABLE IF NOT EXISTS events (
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
                error_code TEXT,
                infisical_locations TEXT
            );
            CREATE INDEX IF NOT EXISTS events_expires_at ON events(expires_at);
            """
        guard exec(create) else {
            _ = exec("ROLLBACK;")
            return false
        }
        if !columnExists("host") {
            guard exec("ALTER TABLE events ADD COLUMN host TEXT;") else {
                _ = exec("ROLLBACK;")
                return false
            }
        }
        if !columnExists("relay_name") {
            guard exec("ALTER TABLE events ADD COLUMN relay_name TEXT;") else {
                _ = exec("ROLLBACK;")
                return false
            }
        }
        if !columnExists("provider") {
            guard exec("ALTER TABLE events ADD COLUMN provider TEXT NOT NULL DEFAULT 'github';") else {
                _ = exec("ROLLBACK;")
                return false
            }
        }
        if !columnExists("outcome") {
            guard exec("ALTER TABLE events ADD COLUMN outcome TEXT NOT NULL DEFAULT 'served';") else {
                _ = exec("ROLLBACK;")
                return false
            }
        }
        if !columnExists("error_code") {
            guard exec("ALTER TABLE events ADD COLUMN error_code TEXT;") else {
                _ = exec("ROLLBACK;")
                return false
            }
        }
        if !columnExists("infisical_locations") {
            guard exec("ALTER TABLE events ADD COLUMN infisical_locations TEXT;") else {
                _ = exec("ROLLBACK;")
                return false
            }
        }
        // SQLite cannot drop NOT NULL on grant_id in place; rebuild when the v3 column is tight.
        if grantIDIsNotNull() {
            guard rebuildEventsAllowingNullGrantID() else {
                _ = exec("ROLLBACK;")
                return false
            }
        }
        guard exec("PRAGMA user_version = \(Self.schemaVersion);") else {
            _ = exec("ROLLBACK;")
            return false
        }
        guard exec("COMMIT;") else {
            _ = exec("ROLLBACK;")
            return false
        }
        return true
    }

    /// Rows of any other provider (a removed one, or one a newer build wrote) stay in the file:
    /// history is an audit record, so they are hidden at read time and never deleted.
    private static let knownProviderList = AuditProvider.allCases
        .map { "'\($0.rawValue)'" }
        .joined(separator: ", ")

    /// Whether `events` has a column named `name` (`PRAGMA table_info`).
    private func columnExists(_ name: String) -> Bool {
        guard let db else { return false }
        var statement: OpaquePointer?
        guard prepare("PRAGMA table_info(events);", statement: &statement, db: db),
              let statement
        else { return false }
        defer { sqlite3_finalize(statement) }
        while sqlite3_step(statement) == SQLITE_ROW {
            // table_info: cid, name, type, notnull, dflt_value, pk
            if let column = Self.columnText(statement, 1), column == name {
                return true
            }
        }
        return false
    }

    /// `true` when `grant_id` is declared NOT NULL (v3 and earlier).
    private func grantIDIsNotNull() -> Bool {
        guard let db else { return false }
        var statement: OpaquePointer?
        guard prepare("PRAGMA table_info(events);", statement: &statement, db: db),
              let statement
        else { return false }
        defer { sqlite3_finalize(statement) }
        while sqlite3_step(statement) == SQLITE_ROW {
            guard let column = Self.columnText(statement, 1), column == "grant_id" else { continue }
            return sqlite3_column_int(statement, 3) != 0
        }
        return false
    }

    /// Copies `events` into the current schema with nullable `grant_id`, then replaces the old table.
    /// Does not copy the primary key: some on-disk files name it `rowid` instead of `id`.
    private func rebuildEventsAllowingNullGrantID() -> Bool {
        let createNew = """
            CREATE TABLE events_new (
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
                error_code TEXT,
                infisical_locations TEXT
            );
            """
        guard exec(createNew) else { return false }
        let copy = """
            INSERT INTO events_new (
                at, expires_at, client_product, client_name, agent_pid, process_chain, reason,
                owner, repositories, permissions, grant_id, authorized_now, token_expires_at,
                token_fingerprint, cached, host, relay_name, provider, outcome, error_code,
                infisical_locations
            )
            SELECT
                at, expires_at, client_product, client_name, agent_pid, process_chain, reason,
                owner, repositories, permissions, grant_id, authorized_now, token_expires_at,
                token_fingerprint, cached, host, relay_name, provider,
                COALESCE(outcome, 'served'), error_code, infisical_locations
            FROM events;
            """
        guard exec(copy) else { return false }
        guard exec("DROP TABLE events;") else { return false }
        guard exec("ALTER TABLE events_new RENAME TO events;") else { return false }
        guard exec("CREATE INDEX IF NOT EXISTS events_expires_at ON events(expires_at);") else {
            return false
        }
        return true
    }

    // MARK: - SQLite helpers

    private func exec(_ sql: String) -> Bool {
        guard let db else { return false }
        var errorMessage: UnsafeMutablePointer<CChar>?
        let status = sqlite3_exec(db, sql, nil, nil, &errorMessage)
        if status != SQLITE_OK {
            let message = errorMessage.map { Self.string(fromCString: $0) } ?? "sqlite3_exec \(status)"
            if let errorMessage { sqlite3_free(errorMessage) }
            Self.logger.error("history exec failed: \(message, privacy: .public)")
            return false
        }
        return true
    }

    private func prepare(_ sql: String, statement: inout OpaquePointer?, db: OpaquePointer) -> Bool {
        let status = sqlite3_prepare_v2(db, sql, -1, &statement, nil)
        guard status == SQLITE_OK else {
            Self.logger.error("history prepare failed: \(Self.errorMessage(from: db), privacy: .public)")
            return false
        }
        return true
    }

    private static func errorMessage(from db: OpaquePointer) -> String {
        string(fromCString: sqlite3_errmsg(db))
    }

    private static func string(fromCString pointer: UnsafePointer<CChar>?) -> String {
        guard let pointer else { return "unknown sqlite error" }
        return String(cString: pointer)
    }

    private func bindInt64(_ statement: OpaquePointer?, _ index: Int32, _ value: Int64) {
        sqlite3_bind_int64(statement, index, value)
    }

    private func bindText(_ statement: OpaquePointer?, _ index: Int32, _ value: String) {
        let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
        _ = value.withCString { pointer in
            sqlite3_bind_text(statement, index, pointer, -1, transient)
        }
    }

    private func bindOptionalText(_ statement: OpaquePointer?, _ index: Int32, _ value: String?) {
        if let value {
            bindText(statement, index, value)
        } else {
            sqlite3_bind_null(statement, index)
        }
    }

    private static func unixSeconds(_ date: Date) -> Int64 {
        Int64(date.timeIntervalSince1970.rounded(.down))
    }

    private static func encodeJSON<T: Encodable>(_ value: T) throws -> String {
        let data = try JSONEncoder().encode(value)
        guard let string = String(data: data, encoding: .utf8) else {
            throw HistoryStoreError.encoding
        }
        return string
    }

    private static func row(from statement: OpaquePointer?) -> HistoryEvent? {
        guard let statement else { return nil }
        // Column order matches fetchAll SELECT (0…21).
        let at = sqlite3_column_int64(statement, 0)
        let expiresAt = sqlite3_column_int64(statement, 1)
        guard let clientProduct = columnText(statement, 2),
              let clientName = columnText(statement, 3),
              let processChain = columnText(statement, 5),
              let owner = columnText(statement, 7),
              let repositoriesRaw = columnText(statement, 8),
              let permissionsRaw = columnText(statement, 9),
              let tokenFingerprint = columnText(statement, 13)
        else { return nil }

        let grantID: UUID?
        if sqlite3_column_type(statement, 10) == SQLITE_NULL {
            grantID = nil
        } else if let grantRaw = columnText(statement, 10) {
            grantID = UUID(uuidString: grantRaw)
            // Malformed UUID → skip the row rather than invent an id.
            if grantID == nil { return nil }
        } else {
            return nil
        }

        let agentPID: Int32? = sqlite3_column_type(statement, 4) == SQLITE_NULL
            ? nil
            : sqlite3_column_int(statement, 4)
        let reason: String? = sqlite3_column_type(statement, 6) == SQLITE_NULL
            ? nil
            : columnText(statement, 6)
        let authorizedNow = sqlite3_column_int(statement, 11) != 0
        let tokenExpiresAt = sqlite3_column_int64(statement, 12)
        let cached = sqlite3_column_int(statement, 14) != 0
        let host: String? = sqlite3_column_type(statement, 15) == SQLITE_NULL
            ? nil
            : columnText(statement, 15)
        let relayName: String? = sqlite3_column_type(statement, 16) == SQLITE_NULL
            ? nil
            : columnText(statement, 16)
        let provider = columnText(statement, 17) ?? AuditProvider.github.rawValue
        let outcome = columnText(statement, 18) ?? HistoryOutcome.served.rawValue
        let errorCode: String? = sqlite3_column_type(statement, 19) == SQLITE_NULL
            ? nil
            : columnText(statement, 19)

        let repositories = (try? JSONDecoder().decode([String].self, from: Data(repositoriesRaw.utf8))) ?? []
        let permissions = (try? JSONDecoder().decode([String: String].self, from: Data(permissionsRaw.utf8))) ?? [:]
        let locations = columnText(statement, 20).flatMap {
            try? JSONDecoder().decode([InfisicalSecretLocation].self, from: Data($0.utf8))
        } ?? []

        return HistoryEvent(
            at: Date(timeIntervalSince1970: TimeInterval(at)),
            expiresAt: Date(timeIntervalSince1970: TimeInterval(expiresAt)),
            clientProduct: clientProduct,
            clientName: clientName,
            agentPID: agentPID,
            processChain: processChain,
            reason: reason,
            owner: owner,
            repositories: repositories,
            permissions: permissions,
            grantID: grantID,
            authorizedNow: authorizedNow,
            tokenExpiresAt: Date(timeIntervalSince1970: TimeInterval(tokenExpiresAt)),
            tokenFingerprint: tokenFingerprint,
            cached: cached,
            host: host,
            relayName: relayName,
            provider: provider,
            outcome: outcome,
            errorCode: errorCode,
            infisicalLocations: locations
        )
    }

    private static func columnText(_ statement: OpaquePointer, _ index: Int32) -> String? {
        guard let pointer = sqlite3_column_text(statement, index) else { return nil }
        let byteCount = Int(sqlite3_column_bytes(statement, index))
        return String(decoding: UnsafeBufferPointer(start: pointer, count: byteCount), as: UTF8.self)
    }
}

enum HistoryStoreError: Error {
    case encoding
}

/// One persisted history row (read shape for tests and the History screen).
struct HistoryEvent: Sendable, Equatable {
    let at: Date
    let expiresAt: Date
    let clientProduct: String
    let clientName: String
    let agentPID: Int32?
    let processChain: String
    let reason: String?
    let owner: String
    let repositories: [String]
    let permissions: [String: String]
    /// Nil for refusals that never resolved a grant.
    let grantID: UUID?
    let authorizedNow: Bool
    let tokenExpiresAt: Date
    let tokenFingerprint: String
    let cached: Bool
    /// Paired relay `relayID` (uuid string) when recorded; nil for local / pre-v2 rows.
    let host: String?
    /// Paired relay display name; nil for local / pre-v2 rows.
    let relayName: String?
    /// `github`, `infisical`, or `kubernetes`. Pre-v3 rows read back as `github`.
    let provider: String
    /// ``HistoryOutcome`` raw value. Pre-v4 rows read back as `served`.
    let outcome: String
    /// `AgentErrorCode.rawValue` when refused / failed; nil when served.
    let errorCode: String?
    let infisicalLocations: [InfisicalSecretLocation]

    init(
        at: Date,
        expiresAt: Date,
        clientProduct: String,
        clientName: String,
        agentPID: Int32?,
        processChain: String,
        reason: String?,
        owner: String,
        repositories: [String],
        permissions: [String: String],
        grantID: UUID?,
        authorizedNow: Bool,
        tokenExpiresAt: Date,
        tokenFingerprint: String,
        cached: Bool,
        host: String?,
        relayName: String?,
        provider: String = AuditProvider.github.rawValue,
        outcome: String = HistoryOutcome.served.rawValue,
        errorCode: String? = nil,
        infisicalLocations: [InfisicalSecretLocation] = []
    ) {
        self.at = at
        self.expiresAt = expiresAt
        self.clientProduct = clientProduct
        self.clientName = clientName
        self.agentPID = agentPID
        self.processChain = processChain
        self.reason = reason
        self.owner = owner
        self.repositories = repositories
        self.permissions = permissions
        self.grantID = grantID
        self.authorizedNow = authorizedNow
        self.tokenExpiresAt = tokenExpiresAt
        self.tokenFingerprint = tokenFingerprint
        self.cached = cached
        self.host = host
        self.relayName = relayName
        self.provider = provider
        self.outcome = outcome
        self.errorCode = errorCode
        self.infisicalLocations = infisicalLocations
    }
}
