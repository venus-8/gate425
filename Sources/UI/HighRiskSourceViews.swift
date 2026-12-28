import SwiftUI

/// Stable accessibility identifiers for the high-risk surfaces (UI tests rely on them).
enum HighRiskAccessibility {
    static let field = "high-risk-secret-field"
    static let sourceBadge = "source-high-risk-badge"
    static let caution = "approval-high-risk-caution"
}

/// Settings → Sources: the pill after the provider pill on a high-risk row.
struct HighRiskSourceBadge: View {
    var body: some View {
        SettingsRiskPill(risk: .highRisk)
            .accessibilityIdentifier(HighRiskAccessibility.sourceBadge)
    }
}

struct SettingsRiskPill: View {
    let risk: SourceGroupRisk

    var body: some View {
        let highRisk = risk == .highRisk
        Text(highRisk ? "High-risk" : "Ordinary")
            .font(Theme.Typography.labelSM)
            .foregroundStyle(highRisk ? Theme.Colors.onWarningContainer : Theme.Colors.onSurfaceVariant)
            .padding(.horizontal, Theme.Spacing.gutterSM)
            .padding(.vertical, Theme.Spacing.gutterXXS)
            .background(highRisk ? Theme.Colors.warningContainer : Theme.Colors.surfaceContainer, in: Capsule())
            .overlay {
                Capsule().strokeBorder(
                    highRisk ? Theme.Colors.warning : Theme.Colors.outlineVariant,
                    lineWidth: Theme.Layout.hairline
                )
            }
    }
}

/// Approval panels: the caution for a request that would use a high-risk source.
struct HighRiskCautionBanner: View {
    let sourceName: String?

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
            Label("High-risk source", systemImage: "exclamationmark.triangle")
                .font(Theme.Typography.labelLG)
            if let sourceName, !sourceName.isEmpty {
                Text(verbatim: sourceName)
                    .font(Theme.Typography.bodyMD)
                    .lineLimit(2)
            }
            Text("Review this source carefully before approving access.")
                .font(Theme.Typography.bodySM)
        }
        .foregroundStyle(Theme.Colors.onWarningContainer)
        .padding(Theme.Spacing.gutterSM)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.warningContainer)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                .stroke(Theme.Colors.warning, lineWidth: Theme.Layout.hairline)
        )
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier(HighRiskAccessibility.caution)
    }
}
