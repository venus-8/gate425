import Combine
import Foundation

/// In-memory Check reports for Settings → GitHub Apps. Never written to disk; quitting
/// drops every entry. Reports are shown only while they match the App and its signing key.
@MainActor
final class GitHubAppCheckStore: ObservableObject {
    struct Entry: Equatable, Sendable {
        let report: GitHubAppCheckReport
        let checkedAt: Date
    }

    private var entries: [GitHubAppRecord.ID: Entry] = [:]

    /// Last report for `id`, or `nil` when none was stored.
    func entry(for id: GitHubAppRecord.ID) -> Entry? {
        entries[id]
    }

    /// Report for `app` only while the App and its key still match the Check.
    func entry(matching app: GitHubAppRecord) -> Entry? {
        guard let entry = entries[app.id], entry.report.signingKey?.matches(app) == true
        else { return nil }
        return entry
    }

    /// Most recent valid entry among `apps`, if any.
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

    /// Returns reports that still apply and stores those backed by a signing key.
    @discardableResult
    func record(
        _ report: GitHubAppCheckReport, matching apps: [GitHubAppRecord], checkedAt: Date = Date()
    ) -> GitHubAppCheckReport? {
        guard report.isCurrent(in: apps) else { return nil }
        if let key = report.signingKey {
            entries[key.recordID] = Entry(report: report, checkedAt: checkedAt)
            objectWillChange.send()
        }
        return report
    }

    func remove(id: GitHubAppRecord.ID) {
        guard entries.removeValue(forKey: id) != nil else { return }
        objectWillChange.send()
    }
}
