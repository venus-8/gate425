import Combine
import Foundation

/// In-memory Check reports for Settings → GitHub Apps. Never written to disk; quitting
/// drops every entry. A report is shown only while the App still exists and its key fingerprint
/// matches, so Replace hides a stale "Checked …".
@MainActor
final class GitHubAppCheckStore: ObservableObject {
    struct Entry: Equatable, Sendable {
        let report: GitHubAppCheckReport
        let checkedAt: Date
        /// SHA-256 fingerprint of the key at check time; must match the live App's fingerprint.
        let keyFingerprintSHA256: String
    }

    private var entries: [GitHubAppRecord.ID: Entry] = [:]

    /// Last report for `id`, or `nil` when none was stored.
    func entry(for id: GitHubAppRecord.ID) -> Entry? {
        entries[id]
    }

    /// Report for `app` only when a stored fingerprint still matches the live key.
    func entry(matching app: GitHubAppRecord) -> Entry? {
        guard let entry = entries[app.id],
              let live = app.keyFingerprintSHA256,
              entry.keyFingerprintSHA256 == live
        else { return nil }
        return entry
    }

    /// Most recent valid entry among `apps` (fingerprint match), if any.
    func newestMatching(in apps: [GitHubAppRecord]) -> (app: GitHubAppRecord, entry: Entry)? {
        var best: (GitHubAppRecord, Entry)?
        for app in apps {
            guard let entry = entry(matching: app) else { continue }
            if best == nil || entry.checkedAt > best!.1.checkedAt {
                best = (app, entry)
            }
        }
        return best.map { (app: $0.0, entry: $0.1) }
    }

    /// Keeps the report for `id`. Skips when `fingerprint` is empty (key metadata not known yet).
    func store(id: GitHubAppRecord.ID, report: GitHubAppCheckReport, fingerprint: String, checkedAt: Date = Date()) {
        let trimmed = fingerprint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        entries[id] = Entry(report: report, checkedAt: checkedAt, keyFingerprintSHA256: trimmed)
        objectWillChange.send()
    }

    func remove(id: GitHubAppRecord.ID) {
        guard entries.removeValue(forKey: id) != nil else { return }
        objectWillChange.send()
    }
}
