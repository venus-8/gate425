import Foundation

/// High-risk marks for the Add and Edit sheets. The mark lives with the broker, which adds the
/// caution to approval requests; a sheet reads it when it opens and writes it after a successful save.
extension Gate425AppDelegate {
    func isHighRisk(_ id: UUID) async -> Bool {
        await broker.highRiskSourceIDs().contains(id)
    }

    func setHighRisk(_ id: UUID, _ highRisk: Bool) async {
        _ = await broker.setSourceHighRisk(id, highRisk: highRisk)
    }
}
