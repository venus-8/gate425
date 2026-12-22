import Foundation

/// Second audit sink: every served `AuditRecord` also lands in `HistoryStore` (outcome
/// `served`). Refusals use ``StoreHistoryRefusalSink``. Failures stay in the store's
/// unified-log category and never reach the broker; `record` never throws or waits on disk.
final class HistoryAuditSink: AuditSink, @unchecked Sendable {
    private let store: HistoryStore

    init(store: HistoryStore) {
        self.store = store
    }

    func record(_ record: AuditRecord) {
        Task {
            await store.insert(record)
        }
    }

    func recordSourceGroupGrant(_ event: SourceGroupGrantAuditEvent) {}
}

/// Runs several `AuditSink`s for one record. Used at the composition root so the broker still
/// takes a single `audit:` value.
struct FanoutAuditSink: AuditSink {
    let sinks: [any AuditSink]

    func record(_ record: AuditRecord) {
        for sink in sinks {
            sink.record(record)
        }
    }

    func recordSourceGroupGrant(_ event: SourceGroupGrantAuditEvent) {
        for sink in sinks {
            sink.recordSourceGroupGrant(event)
        }
    }
}

/// Hourly expired-row purge while the app runs. Cancel on terminate.
enum HistoryPurgeLoop {
    static let intervalNanoseconds: UInt64 = 60 * 60 * 1_000_000_000

    static func start(store: HistoryStore) -> Task<Void, Never> {
        Task {
            while !Task.isCancelled {
                do {
                    try await Task.sleep(nanoseconds: intervalNanoseconds)
                } catch {
                    return
                }
                await store.purgeExpired()
            }
        }
    }
}
