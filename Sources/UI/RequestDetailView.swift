import SwiftUI

/// Request detail inside the Grants window. Layout follows grant detail (Stitch 2d):
/// back to the list, header with time / client / host / outcome, Served line, scope card,
/// client reason (unverified), client path, Open grant when the grant is still live.
struct RequestDetailView: View {
    let request: RecentGateRequest
    let pairedRelays: [PairedRelay]
    /// When non-nil, the grant named by `request.grantID` is still live.
    let liveGrantID: GrantSummary.ID?
    let onBack: () -> Void
    let onOpenGrant: (GrantSummary.ID) -> Void
    /// Back-button label; History passes ``History``, Recent Requests keeps the default.
    var backLabel: String = String(localized: "Recent requests")

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            RequestDetailHeader(onBack: onBack, backLabel: backLabel)
            ScrollView {
                RequestDetailContent(
                    request: request,
                    pairedRelays: pairedRelays,
                    liveGrantID: liveGrantID,
                    onOpenGrant: onOpenGrant
                )
                .padding(Theme.Spacing.gutterXL)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(Theme.Colors.surface)
    }
}

/// Detail chrome: back to Recent requests or History.
struct RequestDetailHeader: View {
    let onBack: () -> Void
    var backLabel: String = String(localized: "Recent requests")

    var body: some View {
        HStack(spacing: Theme.Spacing.gutterMD) {
            Button(action: onBack) {
                HStack(spacing: Theme.Spacing.gutterXS) {
                    Image(systemName: "chevron.left")
                        .font(.system(size: Theme.Layout.grantDetailNavGlyphPointSize, weight: .semibold))
                    Text(backLabel)
                        .font(Theme.Typography.labelSM)
                }
                .foregroundStyle(Theme.Colors.primary)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Spacer(minLength: 0)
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

/// Request detail body without ScrollView (ImageRenderer-safe).
struct RequestDetailContent: View {
    let request: RecentGateRequest
    let pairedRelays: [PairedRelay]
    let liveGrantID: GrantSummary.ID?
    let onOpenGrant: (GrantSummary.ID) -> Void

    private var hostLabel: GrantsHostLabel {
        GrantsMacFilter.hostLabel(host: request.host, pairedRelays: pairedRelays)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterLG) {
            headerSummary
            servedLine
            scopeCard
            if !request.infisicalLocations.isEmpty {
                infisicalLocationsCard
            }
            if let reason = request.reason, !reason.isEmpty {
                reasonBlock(reason)
            }
            if let path = request.clientExecutablePath, !path.isEmpty {
                detailCard(
                    label: String(localized: "Client path"),
                    value: path
                )
            }
            if let liveGrantID {
                Button {
                    onOpenGrant(liveGrantID)
                } label: {
                    Text("Open grant")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onPrimary)
                        .padding(.horizontal, Theme.Spacing.gutterMD)
                        .padding(.vertical, Theme.Spacing.gutterXS)
                        .background(Theme.Colors.primary)
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                }
                .buttonStyle(.plain)
            }
            if let code = request.errorCode, !code.isEmpty {
                detailCard(
                    label: String(localized: "Error code"),
                    value: code
                )
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var infisicalLocationsCard: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            Text("Requested Infisical secrets")
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
            Text(request.infisicalLocations.map { location in
                "\(location.projectID) · \(location.environment) · \(location.secretPath) · \(location.secretName)"
            }.joined(separator: "\n"))
            .font(Theme.Typography.monoSM)
            .foregroundStyle(Theme.Colors.onSurface)
            .fixedSize(horizontal: false, vertical: true)
            .textSelection(.enabled)
        }
        .padding(Theme.Spacing.gutterLG)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.card)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
    }

    private var headerSummary: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                Text(
                    UIFormatting.gateRecentPrimaryLine(
                        macName: UIFormatting.macHostDisplayName(hostLabel),
                        clientProduct: request.clientProduct
                    )
                )
                .font(Theme.Typography.headlineMD)
                .foregroundStyle(Theme.Colors.onSurface)
                HStack(spacing: Theme.Spacing.gutterSM) {
                    Text(UIFormatting.clockTimeText(at: request.time))
                        .font(Theme.Typography.monoSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .monospacedDigit()
                    Text(UIFormatting.gateRecentDetailLine(op: request.op, target: request.target))
                        .font(Theme.Typography.monoSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .lineLimit(1)
                    if let tier = request.tier {
                        Text(UIFormatting.recentRequestTierLabel(tier))
                            .font(Theme.Typography.labelSM)
                            .foregroundStyle(Theme.Colors.onSecondaryContainer)
                            .padding(.horizontal, Theme.Spacing.gutterSM)
                            .padding(.vertical, Theme.Spacing.gutterXXS)
                            .background(Theme.Colors.secondaryContainer)
                            .clipShape(Capsule())
                    }
                }
            }
            Spacer(minLength: Theme.Spacing.gutterSM)
            RecentRequestOutcomeBadge(outcome: request.outcome)
        }
    }

    private var servedLine: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
            Text("Served")
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
            Text(UIFormatting.recentRequestServedHowLabel(request.servedHow))
                .font(Theme.Typography.bodyMD)
                .foregroundStyle(Theme.Colors.onSurface)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var scopeCard: some View {
        VStack(spacing: 0) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.gutterMD) {
                Text("Owner")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                Spacer(minLength: Theme.Spacing.gutterSM)
                if request.owner.isEmpty {
                    Text("Unknown")
                        .font(Theme.Typography.monoSM)
                        .foregroundStyle(Theme.Colors.onSurface)
                } else {
                    CopyableText(request.owner)
                }
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)
            if !request.repositories.isEmpty {
                Divider().overlay(Theme.Colors.outlineVariant)
                scopeRow(
                    label: String(localized: "Repositories"),
                    value: UIFormatting.repositoriesDisplayText(
                        owner: request.owner,
                        repositories: request.repositories
                    )
                )
            }
            if !request.permissions.isEmpty {
                Divider().overlay(Theme.Colors.outlineVariant)
                HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                    Text("Permissions")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .padding(.top, Theme.Spacing.gutterXXS)
                    BroadPermissionChips(permissions: request.permissions, emphasisedKeys: [])
                        .frame(maxWidth: .infinity, alignment: .trailing)
                }
                .padding(.horizontal, Theme.Spacing.gutterLG)
                .padding(.vertical, Theme.Spacing.gutterMD)
            }
            if let relayName = request.relayName, !relayName.isEmpty {
                Divider().overlay(Theme.Colors.outlineVariant)
                scopeRow(label: String(localized: "Relay"), value: relayName)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.card)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }

    private func scopeRow(label: String, value: String) -> some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            Text(label)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
            Spacer(minLength: Theme.Spacing.gutterSM)
            Text(value)
                .font(Theme.Typography.monoSM)
                .foregroundStyle(Theme.Colors.onSurface)
                .multilineTextAlignment(.trailing)
                .lineLimit(2)
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterSM)
    }

    private func reasonBlock(_ reason: String) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            HStack {
                Text("Why (client-supplied reason)")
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

    private func detailCard(label: String, value: String) -> some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            Text(label)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
            Spacer(minLength: Theme.Spacing.gutterSM)
            Text(value)
                .font(Theme.Typography.monoSM)
                .foregroundStyle(Theme.Colors.onSurface)
                .multilineTextAlignment(.trailing)
                .lineLimit(3)
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterSM)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.card)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }
}
