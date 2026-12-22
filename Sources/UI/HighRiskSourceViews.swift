import SwiftUI

/// Stable accessibility identifiers for the high-risk surfaces (UI tests rely on them).
enum HighRiskAccessibility {
    static let field = "high-risk-secret-field"
    static let sourceBadge = "source-high-risk-badge"
    static let caution = "approval-high-risk-caution"
}

/// Add and Edit sheets: one compact amber row, a checkbox on the left and the consequence on
/// the right (Stitch "High-risk / Broad-grant Caution Option"). Same for every source type.
struct HighRiskSourceField: View {
    @Binding var isOn: Bool

    var body: some View {
        HStack(spacing: Theme.Spacing.gutterXS) {
            Toggle(isOn: $isOn) {
                HStack(spacing: Theme.Spacing.gutterXS) {
                    Image(systemName: "exclamationmark.triangle")
                        .font(Theme.Typography.labelSM)
                        .accessibilityHidden(true)
                    Text("High-risk secret")
                        .font(Theme.Typography.labelSM)
                }
            }
            .toggleStyle(.checkbox)
            .accessibilityIdentifier(HighRiskAccessibility.field)
            Spacer(minLength: Theme.Spacing.gutterSM)
            Text("Requires explicit approval")
                .font(Theme.Typography.bodySM)
        }
        .foregroundStyle(Theme.Colors.onWarningContainer)
        .padding(.horizontal, Theme.Spacing.gutterSM)
        .padding(.vertical, Theme.Spacing.gutterXS)
        .background(Theme.Colors.warningContainer.opacity(0.6))
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                .stroke(Theme.Colors.warning, lineWidth: Theme.Layout.hairline)
        )
    }
}

/// Settings → Sources: the pill after the provider pill on a high-risk row.
struct HighRiskSourceBadge: View {
    var body: some View {
        Text("High-risk")
            .font(Theme.Typography.labelSM)
            .foregroundStyle(Theme.Colors.onWarningContainer)
            .padding(.horizontal, Theme.Spacing.gutterSM)
            .padding(.vertical, Theme.Spacing.gutterXXS)
            .background(Theme.Colors.warningContainer)
            .clipShape(Capsule())
            .overlay(Capsule().stroke(Theme.Colors.warning, lineWidth: Theme.Layout.hairline))
            .accessibilityIdentifier(HighRiskAccessibility.sourceBadge)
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
