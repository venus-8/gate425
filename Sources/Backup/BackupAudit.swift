import Foundation
import os

/// One unified-log line per export and restore, in the audit category: names and counts, never a
/// value. The in-app history stores token requests only and has no row for these.
enum BackupAudit {
    private static let logger = Logger(subsystem: "app.gate425", category: "audit")

    static func record(_ line: String) {
        logger.notice("\(line, privacy: .public)")
    }

    static func exportLine(included: [BackupItem], omitted: [BackupItem]) -> String {
        "backup export: sources=\(included.count) names=\(list(included)) omitted=\(list(omitted))"
    }

    static func restoreLine(_ report: BackupRestoreReport) -> String {
        "backup restore: restored=\(report.restored.count) names=\(list(report.restored)) "
            + "skipped=\(list(report.skipped.map(\.item))) "
            + "failed=\(list(report.failure.map { [$0.item] } ?? [])) "
            + "not_attempted=\(list(report.notAttempted))"
    }

    /// Quoted and escaped, so a name cannot fake another `key=value` on the line.
    private static func list(_ items: [BackupItem]) -> String {
        "[" + items.map { "\($0.kind.rawValue):\($0.name.debugDescription)" }.joined(separator: ",") + "]"
    }
}
