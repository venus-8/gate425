import Foundation

/// Wall clock for row `at` / `expires_at` and purge. Injected so tests pin TTL edges.
protocol HistoryClock: Sendable {
    func now() -> Date
}

struct SystemHistoryClock: HistoryClock {
    func now() -> Date { Date() }
}
