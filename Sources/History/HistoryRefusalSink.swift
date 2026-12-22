import Foundation

/// One refused / failed / timed-out token op for the local history store. Written from
/// the broker's `noteRecentRequest` when the outcome is not served; served rows stay on the
/// audit fan-out path only.
struct HistoryRefusalRecord: Sendable, Equatable {
    let time: Date
    let clientProduct: String
    let clientName: String
    let agentPID: Int32?
    let processChain: String
    let reason: String?
    let owner: String
    let repositories: [String]
    let permissions: [String: String]
    let grantID: UUID?
    let host: String?
    let relayName: String?
    let provider: AuditProvider
    /// `denied` / `timedOut` / `failed` (``HistoryOutcome``).
    let outcome: String
    let errorCode: String?
    var infisicalLocations: [InfisicalSecretLocation] = []
}

/// Broker-facing sink for refusal history rows. Sync like ``AuditSink``; disk work is async inside.
protocol HistoryRefusalSink: Sendable {
    func recordRefusal(_ record: HistoryRefusalRecord)
}

/// Fire-and-forget insert into ``HistoryStore``. Failures stay in the store's log category.
final class StoreHistoryRefusalSink: HistoryRefusalSink, @unchecked Sendable {
    private let store: HistoryStore

    init(store: HistoryStore) {
        self.store = store
    }

    func recordRefusal(_ record: HistoryRefusalRecord) {
        UnifiedLogAuditSink.recordInfisicalLocations(
            record.infisicalLocations, identity: record.owner, grantID: record.grantID, outcome: record.outcome
        )
        Task {
            await store.insertRefusal(record)
        }
    }
}
