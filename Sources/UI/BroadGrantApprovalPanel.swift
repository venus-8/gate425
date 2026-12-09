import SwiftUI

/// Stitch screen 7b elevated-access approval. Shown when
/// `AuthorizationRequest.broadReasons` is non-empty. Deny is the default action (Return and Esc).
/// Severe (owner-wide or admin): Allow stays disabled until the confirmation checkbox is ticked.
/// Mild (above-tier permission only): no checkbox; Allow is ready at once.
struct BroadGrantApprovalPanel: View {
    let item: PendingAuthorizationSummary
    let bindingCode: String?
    var biometryAvailable: Bool = false
    var isVerifying: Bool = false
    /// Seed for the confirmation checkbox (ImageRenderer fixtures with the box ticked).
    var initiallyUnderstood: Bool = false
    let onAllow: () -> Void
    let onDeny: () -> Void

    @State private var confirmation: BroadGrantConfirmationState

    private var severity: BroadGrantSeverity {
        BroadGrant.severity(of: item.request.broadReasons)
    }

    init(
        item: PendingAuthorizationSummary,
        bindingCode: String?,
        biometryAvailable: Bool = false,
        isVerifying: Bool = false,
        initiallyUnderstood: Bool = false,
        onAllow: @escaping () -> Void,
        onDeny: @escaping () -> Void
    ) {
        self.item = item
        self.bindingCode = bindingCode
        self.biometryAvailable = biometryAvailable
        self.isVerifying = isVerifying
        self.initiallyUnderstood = initiallyUnderstood
        self.onAllow = onAllow
        self.onDeny = onDeny
        let severity = BroadGrant.severity(of: item.request.broadReasons)
        _confirmation = State(
            initialValue: BroadGrantConfirmationState(
                severity: severity,
                understood: initiallyUnderstood
            )
        )
    }

    var body: some View {
        let request = item.request
        let phonePath = bindingCode.map { !$0.isEmpty } ?? false
        VStack(spacing: 0) {
            broadHeader
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                reasonsBlock(request)
                Text(
                    String(
                        localized: "Separate from the login · valid for \(String(request.ttlHours)) h"
                    )
                )
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .fixedSize(horizontal: false, vertical: true)
                clientBlock(request)
                scopeCard(request)
                if let reason = request.unverifiedReason, !reason.isEmpty {
                    reasonBlock(reason)
                }
                if request.broadReasons.contains(.allRepositories) {
                    Text("Agents usually need two or three repositories. Deny and ask the agent to name them.")
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if phonePath, let bindingCode {
                    phoneAuthorizer(code: bindingCode)
                }
                confirmationAndActions
            }
            .padding(Theme.Spacing.gutterXL)
            broadFooter
        }
        .background(Theme.Colors.surface)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }

    // MARK: - Header / footer

    private var headerOnFill: Color {
        switch severity {
        case .mild: Theme.Colors.onTertiaryContainer
        case .severe: Theme.Colors.onWarningContainer
        }
    }

    private var headerFill: Color {
        switch severity {
        case .mild: Theme.Colors.tertiaryContainer
        case .severe: Theme.Colors.warningContainer
        }
    }

    private var broadHeader: some View {
        HStack(spacing: Theme.Spacing.gutterSM) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: Theme.Layout.approvalHeaderGlyphPointSize))
                .foregroundStyle(headerOnFill)
            elevatedHeaderTitle
                .font(Theme.Typography.titleSM)
                .foregroundStyle(headerOnFill)
            Spacer(minLength: Theme.Spacing.gutterSM)
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let seconds = max(0, Int(item.deadline.timeIntervalSince(context.date).rounded(.down)))
                Text(UIFormatting.broadGrantSecondsLeftLabel(secondsRemaining: seconds))
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(headerOnFill)
                    .monospacedDigit()
            }
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterMD)
        .background(headerFill)
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(Theme.Colors.outlineVariant)
                .frame(height: Theme.Layout.hairline)
        }
    }

    /// Local title unchanged; relayed truncates the relay name after the fixed prefix.
    /// Mild uses "Extra permission…"; severe keeps "Elevated access…".
    @ViewBuilder
    private var elevatedHeaderTitle: some View {
        if let relay = item.request.relayHost, !relay.isEmpty {
            HStack(spacing: Theme.Spacing.gutterXXS) {
                Text(headerFromPrefix)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                Text(relay)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
        } else {
            Text(headerLocalTitle)
                .lineLimit(1)
        }
    }

    private var headerFromPrefix: String {
        switch severity {
        case .mild: String(localized: "Extra permission requested from")
        case .severe: UIFormatting.elevatedHeaderFromPrefix()
        }
    }

    private var headerLocalTitle: String {
        switch severity {
        case .mild: String(localized: "Extra permission requested")
        case .severe: String(localized: "Elevated access requested")
        }
    }

    private var broadFooter: some View {
        HStack(spacing: Theme.Spacing.gutterSM) {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let seconds = max(0, Int(item.deadline.timeIntervalSince(context.date).rounded(.down)))
                Text(UIFormatting.broadGrantFooterCountdown(secondsRemaining: seconds))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .monospacedDigit()
            }
            Spacer(minLength: Theme.Spacing.gutterSM)
            Text(UIFormatting.broadGrantLimitLabel(seconds: Int(item.deadline.timeIntervalSince(item.startedAt).rounded())))
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .monospacedDigit()
        }
        .padding(.horizontal, Theme.Spacing.gutterXL)
        .padding(.vertical, Theme.Spacing.gutterMD)
        .background(Theme.Colors.surfaceContainerLow)
        .overlay(alignment: .top) {
            Rectangle()
                .fill(Theme.Colors.outlineVariant)
                .frame(height: Theme.Layout.hairline)
        }
    }

    // MARK: - Reasons / client / scope

    private func reasonsBlock(_ request: AuthorizationRequest) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            Text("Why this request is flagged as elevated")
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.broadReasonsTitle)
            ForEach(Array(request.broadReasons.enumerated()), id: \.offset) { _, reason in
                HStack(alignment: .center, spacing: Theme.Spacing.gutterXS) {
                    Circle()
                        .fill(Theme.Colors.warning)
                        .frame(
                            width: Theme.Layout.broadReasonBulletSize,
                            height: Theme.Layout.broadReasonBulletSize
                        )
                    Text(BroadGrant.reasonLine(reason, owner: request.owner))
                        .font(reasonUsesMono(reason) ? Theme.Typography.monoSM : Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.onSurface)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterSM)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.surfaceContainerLow)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }

    private func reasonUsesMono(_ reason: BroadReason) -> Bool {
        switch reason {
        case .adminPermission, .elevatedPermission: true
        case .allRepositories: false
        }
    }

    private func clientBlock(_ request: AuthorizationRequest) -> some View {
        HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                HStack(spacing: Theme.Spacing.gutterSM) {
                    Text("GitHub")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onPrimary)
                        .padding(.horizontal, Theme.Spacing.gutterSM)
                        .padding(.vertical, Theme.Spacing.gutterXXS)
                        .background(Theme.Colors.primary)
                        .clipShape(Capsule())
                    Text(request.clientProduct)
                        .font(Theme.Typography.headlineMD)
                        .foregroundStyle(Theme.Colors.onSurface)
                        .lineLimit(1)
                    Text(request.clientName)
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .lineLimit(1)
                }
                if !request.processChain.isEmpty {
                    Text(request.processChain)
                        .font(Theme.Typography.monoSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .lineLimit(2)
                }
                if let relayHost = request.relayHost, !relayHost.isEmpty {
                    HStack(spacing: Theme.Spacing.gutterXS) {
                        Image(systemName: "desktopcomputer")
                            .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        Text(UIFormatting.relayedFromLine(relayHost))
                            .font(Theme.Typography.bodySM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                            .lineLimit(1)
                    }
                }
            }
            Spacer(minLength: Theme.Spacing.gutterSM)
            Text(UIFormatting.ttlHoursPillText(request.ttlHours))
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurface)
                .monospacedDigit()
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .background(Theme.Colors.approvalTTLPill)
                .clipShape(Capsule())
                .overlay(Capsule().stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline))
        }
    }

    private func scopeCard(_ request: AuthorizationRequest) -> some View {
        let emphasised = BroadGrant.emphasisedPermissionKeys(reasons: request.broadReasons)
        return VStack(spacing: 0) {
            scopeRow(label: String(localized: "GitHub Owner"), value: request.owner)
            Divider().overlay(Theme.Colors.outlineVariant)
            repositoriesRow(request)
            if let appLine = appDisplayLine(request) {
                Divider().overlay(Theme.Colors.outlineVariant)
                scopeRow(label: String(localized: "GitHub App"), value: appLine)
            }
            if !request.permissions.isEmpty {
                Divider().overlay(Theme.Colors.outlineVariant)
                HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                    Text("Permissions")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .padding(.top, Theme.Spacing.gutterXXS)
                    BroadPermissionChips(permissions: request.permissions, emphasisedKeys: emphasised)
                        .frame(maxWidth: .infinity, alignment: .trailing)
                }
                .padding(.horizontal, Theme.Spacing.gutterLG)
                .padding(.vertical, Theme.Spacing.gutterMD)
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

    private func repositoriesRow(_ request: AuthorizationRequest) -> some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            Text("Repositories")
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
            Spacer(minLength: Theme.Spacing.gutterSM)
            if request.repositories == ["*"] {
                HStack(spacing: Theme.Spacing.gutterXS) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: Theme.Layout.approvalPromptGlyphPointSize))
                        .foregroundStyle(Theme.Colors.error)
                    Text("All repositories")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.broadAllReposChipOnFill)
                        .padding(.horizontal, Theme.Spacing.gutterSM)
                        .padding(.vertical, Theme.Spacing.gutterXXS)
                        .background(Theme.Colors.broadAllReposChipFill)
                        .clipShape(Capsule())
                        .overlay(
                            Capsule()
                                .stroke(Theme.Colors.broadAllReposChipBorder, lineWidth: Theme.Layout.hairline)
                        )
                }
            } else {
                Text(
                    UIFormatting.repositoriesDisplayText(
                        owner: request.owner,
                        repositories: request.repositories
                    )
                )
                .font(Theme.Typography.monoSM)
                .foregroundStyle(Theme.Colors.onSurface)
                .multilineTextAlignment(.trailing)
                .lineLimit(2)
            }
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterSM)
    }

    /// Alias only — prompt forbids App ids.
    private func appDisplayLine(_ request: AuthorizationRequest) -> String? {
        if let alias = request.appAlias, !alias.isEmpty { return alias }
        return nil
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

    // MARK: - Confirmation + actions

    private var confirmationAndActions: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
            if severity == .severe {
                Toggle(isOn: Binding(
                    get: { confirmation.understood },
                    set: { confirmation.setUnderstood($0) }
                )) {
                    Text("I understand this grants access to everything listed above")
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.onSurface)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .toggleStyle(.checkbox)
                .disabled(isVerifying)
            }

            HStack(spacing: Theme.Spacing.gutterSM) {
                Button(action: onAllow) {
                    HStack(spacing: Theme.Spacing.gutterXS) {
                        Image(systemName: "touchid")
                            .font(.system(size: Theme.Layout.approvalPromptGlyphPointSize))
                        Text(
                            isVerifying
                                ? "Touch ID listening — rest finger…"
                                : "Allow elevated access with Touch ID"
                        )
                        .font(Theme.Typography.labelSM)
                        .lineLimit(1)
                    }
                    .foregroundStyle(
                        confirmation.canAllow && biometryAvailable && !isVerifying
                            ? Theme.Colors.onSurface
                            : Theme.Colors.onSurfaceVariant
                    )
                    .padding(.horizontal, Theme.Spacing.gutterMD)
                    .padding(.vertical, Theme.Spacing.gutterXS)
                    .background(
                        confirmation.canAllow && biometryAvailable && !isVerifying
                            ? Theme.Colors.card
                            : Theme.Colors.surfaceContainerHigh
                    )
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                            .stroke(
                                confirmation.canAllow
                                    ? Theme.Colors.outline
                                    : Theme.Colors.outlineVariant,
                                lineWidth: Theme.Layout.hairline
                            )
                    )
                }
                .buttonStyle(.plain)
                .disabled(!confirmation.canAllow || !biometryAvailable || isVerifying)

                Spacer(minLength: Theme.Spacing.gutterSM)

                Button(action: onDeny) {
                    HStack(spacing: Theme.Spacing.gutterXS) {
                        Text("Deny")
                            .font(Theme.Typography.labelLG)
                        Text("Esc · ↩")
                            .font(Theme.Typography.labelSM)
                            .opacity(Theme.Opacity.broadDenyShortcutHint)
                    }
                    .foregroundStyle(Theme.Colors.broadDenyOnFill)
                    .padding(.horizontal, Theme.Spacing.gutterLG)
                    .padding(.vertical, Theme.Spacing.gutterXS)
                    .background(Theme.Colors.broadDenyFill)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                            .stroke(Theme.Colors.broadDenyBorder, lineWidth: Theme.Layout.hairline)
                    )
                }
                .buttonStyle(.plain)
                .keyboardShortcut(.defaultAction)
                .disabled(isVerifying)
                // Esc (cancel) in addition to Return (default) — frame: "Esc · ↩".
                .background {
                    Button(action: onDeny) { EmptyView() }
                        .keyboardShortcut(.cancelAction)
                        .opacity(Theme.Opacity.hidden)
                        .allowsHitTesting(false)
                        .accessibilityHidden(true)
                        .disabled(isVerifying)
                }
            }
        }
        .padding(Theme.Spacing.gutterMD)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.card)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }

    private func phoneAuthorizer(code: String) -> some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterLG) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                Text("On your iPhone, approve only if it shows")
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .fixedSize(horizontal: false, vertical: true)
                Text("Face ID required in PassSumo on your iPhone")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            Spacer(minLength: Theme.Spacing.gutterSM)
            Text(code)
                .font(Theme.Typography.displayCode)
                .tracking(Theme.Typography.displayCodeTracking)
                .foregroundStyle(Theme.Colors.primary)
                .monospacedDigit()
                .textSelection(.disabled)
                .lineLimit(1)
                .minimumScaleFactor(Theme.Typography.displayCodeMinimumScaleFactor)
        }
        .padding(Theme.Spacing.gutterLG)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.surfaceContainerHigh)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.primary, lineWidth: Theme.Layout.hairline)
        )
    }
}

// MARK: - Permission chips (7b emphasis)

struct BroadPermissionChips: View {
    let permissions: [String: String]
    let emphasisedKeys: Set<String>

    var body: some View {
        ChipFlowLayout(spacing: Theme.Spacing.gutterXS) {
            ForEach(permissions.keys.sorted(), id: \.self) { key in
                let level = permissions[key] ?? ""
                let emphasised = emphasisedKeys.contains(key.lowercased())
                Text(UIFormatting.permissionChipText(name: key, level: level))
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(
                        emphasised ? Theme.Colors.onWarningContainer : Theme.Colors.onSecondaryContainer
                    )
                    .padding(.horizontal, Theme.Spacing.gutterSM)
                    .padding(.vertical, Theme.Spacing.gutterXXS)
                    .background(
                        emphasised ? Theme.Colors.warningContainer : Theme.Colors.secondaryContainer
                    )
                    .clipShape(Capsule())
                    .overlay(
                        Capsule()
                            .stroke(
                                emphasised ? Theme.Colors.warning : Color.clear,
                                lineWidth: Theme.Layout.hairline
                            )
                    )
                    .fixedSize(horizontal: true, vertical: true)
            }
        }
    }
}
