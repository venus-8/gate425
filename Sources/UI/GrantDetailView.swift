import SwiftUI

/// Stitch screen 2d — grant detail inside the Grants window. Back returns to the list; End Grant
/// ends the grant (same as the row End). No Source App id, no Grant Activity list.
struct GrantDetailView: View {
    let grant: GrantSummary
    let onBack: () -> Void
    let onEnd: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            GrantDetailHeader(grant: grant, onBack: onBack, onEnd: onEnd)
            ScrollView {
                GrantDetailContent(grant: grant)
                    .padding(Theme.Spacing.gutterXL)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(Theme.Colors.surface)
    }
}

/// Detail chrome: back, product chip + title, End Grant.
struct GrantDetailHeader: View {
    let grant: GrantSummary
    let onBack: () -> Void
    let onEnd: () -> Void

    var body: some View {
        HStack(spacing: Theme.Spacing.gutterMD) {
            Button(action: onBack) {
                HStack(spacing: Theme.Spacing.gutterXS) {
                    Image(systemName: "chevron.left")
                        .font(.system(size: Theme.Layout.grantDetailNavGlyphPointSize, weight: .semibold))
                    Text("Grants")
                        .font(Theme.Typography.labelSM)
                }
                .foregroundStyle(Theme.Colors.primary)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Spacer(minLength: Theme.Spacing.gutterSM)

            HStack(spacing: Theme.Spacing.gutterXS) {
                Text("GitHub")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSecondaryContainer)
                    .padding(.horizontal, Theme.Spacing.gutterSM)
                    .padding(.vertical, Theme.Spacing.gutterXXS)
                    .background(Theme.Colors.secondaryContainer)
                    .clipShape(Capsule())
                Text(grant.clientName)
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .lineLimit(1)
            }

            Spacer(minLength: Theme.Spacing.gutterSM)

            Button(action: onEnd) {
                Text("End Grant")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onErrorContainer)
                    .padding(.horizontal, Theme.Spacing.gutterMD)
                    .padding(.vertical, Theme.Spacing.gutterXXS)
                    .background(Theme.Colors.errorContainer)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                            .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                    )
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterSM)
        .background(Theme.Colors.surfaceContainerLow)
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(Theme.Colors.outlineVariant)
                .frame(height: Theme.Layout.hairline)
        }
    }
}

/// Screen 2d body without ScrollView (ImageRenderer does not draw ScrollView content).
struct GrantDetailContent: View {
    let grant: GrantSummary

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterLG) {
            statusSummary
            scopeCard
            if let reason = grant.unverifiedReason, !reason.isEmpty {
                reasonBlock(reason)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var statusSummary: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                Group {
                    switch grant.provider {
                    case .infisical:
                        Text(verbatim: "\(grant.clientProduct) · \(UIFormatting.infisicalIdentityLabel(grant.owner))")
                    case .kubernetes:
                        Text(verbatim: "\(grant.clientProduct) · \(UIFormatting.kubernetesClusterLabel(grant.owner))")
                    case .r2:
                        Text(verbatim: "\(grant.clientProduct) · \(UIFormatting.r2ProfileLabel(grant.owner))")
                    case .wallet:
                        Text(verbatim: "\(grant.clientProduct) · \(UIFormatting.walletLabel(grant.owner))")
                    case .kv:
                        Text(verbatim: "\(grant.clientProduct) · \(UIFormatting.kvGrantLabel(grant.owner))")
                    case .github:
                        Text("\(grant.clientProduct) · \(grant.owner)")
                    }
                }
                .font(Theme.Typography.headlineMD)
                .foregroundStyle(Theme.Colors.onSurface)
                TimelineView(.periodic(from: .now, by: 1)) { context in
                    Text(
                        UIFormatting.grantDetailStatusLine(
                            id: grant.id,
                            expiresAt: grant.expiresAt,
                            now: context.date
                        )
                    )
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .monospacedDigit()
                }
            }
            Spacer(minLength: Theme.Spacing.gutterSM)
            HStack(spacing: Theme.Spacing.gutterXS) {
                Circle()
                    .fill(Theme.Colors.success)
                    .frame(
                        width: Theme.Layout.grantDetailLiveDotSize,
                        height: Theme.Layout.grantDetailLiveDotSize
                    )
                Text("Live")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSuccessContainer)
            }
            .padding(.horizontal, Theme.Spacing.gutterSM)
            .padding(.vertical, Theme.Spacing.gutterXXS)
            .background(Theme.Colors.successContainer)
            .clipShape(Capsule())
        }
    }

    private var scopeCard: some View {
        VStack(spacing: 0) {
            switch grant.provider {
            case .infisical:
                Text(String(localized: "Full access of this machine identity"))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, Theme.Spacing.gutterLG)
                    .padding(.vertical, Theme.Spacing.gutterMD)
            case .kubernetes:
                Text(
                    UIFormatting.kubernetesGrantScopeLine(
                        namespace: grant.kubernetesNamespace ?? "",
                        serviceAccount: grant.kubernetesServiceAccount ?? ""
                    )
                )
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurface)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, Theme.Spacing.gutterLG)
                .padding(.vertical, Theme.Spacing.gutterMD)
            case .r2:
                Text(
                    UIFormatting.r2GrantScopeLine(
                        ttlMinutes: grant.ttlMinutes
                    )
                )
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurface)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, Theme.Spacing.gutterLG)
                .padding(.vertical, Theme.Spacing.gutterMD)
            case .wallet:
                Text(UIFormatting.walletGrantScopeLine(ttlHours: grant.ttlHours))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, Theme.Spacing.gutterLG)
                    .padding(.vertical, Theme.Spacing.gutterMD)
            case .kv:
                Text(UIFormatting.kvGrantScopeLine(ttlHours: grant.ttlHours))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, Theme.Spacing.gutterLG)
                    .padding(.vertical, Theme.Spacing.gutterMD)
            case .github:
                detailRow(
                    label: String(localized: "Repositories"),
                    value: UIFormatting.repositoriesDisplayText(
                        owner: grant.owner,
                        repositories: grant.repositories
                    )
                )
            }
            if grant.provider == .github, !grant.permissions.isEmpty {
                Divider().overlay(Theme.Colors.outlineVariant)
                HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                    Text("Approved Permissions")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    FlowPermissionChips(permissions: grant.permissions)
                        .frame(maxWidth: .infinity, alignment: .trailing)
                }
                .padding(.horizontal, Theme.Spacing.gutterLG)
                .padding(.vertical, Theme.Spacing.gutterMD)
            }
            if !grant.processChain.isEmpty {
                Divider().overlay(Theme.Colors.outlineVariant)
                detailRow(
                    label: String(localized: "Process Chain"),
                    value: grant.processChain,
                    valueColor: Theme.Colors.onSurfaceVariant
                )
            }
            Divider().overlay(Theme.Colors.outlineVariant)
            detailRow(
                label: String(localized: "Approved Via"),
                value: UIFormatting.grantApprovedViaText(
                    via: grant.approvedVia,
                    issuedAt: grant.issuedAt,
                    ttlHours: grant.ttlHours,
                    ttlMinutes: grant.ttlMinutes
                ),
                mono: false
            )
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.card)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }

    private func detailRow(
        label: String,
        value: String,
        valueColor: Color = Theme.Colors.onSurface,
        mono: Bool = true
    ) -> some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            Text(label)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
            Spacer(minLength: Theme.Spacing.gutterSM)
            Text(value)
                .font(mono ? Theme.Typography.monoSM : Theme.Typography.bodySM)
                .foregroundStyle(valueColor)
                .multilineTextAlignment(.trailing)
                .monospacedDigit()
                .lineLimit(3)
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterSM)
    }

    private func reasonBlock(_ reason: String) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            HStack {
                Text("Reason shown at approval")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                Spacer(minLength: Theme.Spacing.gutterSM)
                Text("Unverified text")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onWarningContainer)
                    .padding(.horizontal, Theme.Spacing.gutterSM)
                    .padding(.vertical, Theme.Spacing.gutterXXS)
                    .background(Theme.Colors.warningContainer)
                    .clipShape(Capsule())
            }
            Text("“\(reason)”")
                .font(Theme.Typography.bodyMD)
                .foregroundStyle(Theme.Colors.onSurface)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(Theme.Spacing.gutterMD)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.surfaceContainerLow)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }
}
