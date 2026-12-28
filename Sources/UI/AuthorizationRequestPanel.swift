import SwiftUI

/// Stitch 3b login approval foregrounds effective access. Elevated requests use
/// ``BroadGrantApprovalPanel`` (3c). Allow starts
/// biometry via `ApprovalStartGate`; Deny cancels. A grant is verified only after
/// `evaluatePolicy` succeeds — never by the button alone.
struct AuthorizationRequestPanel: View {
    let item: PendingAuthorizationSummary
    /// Window chrome header; false in the main grants list (section title already names it).
    var showsHeader: Bool = true
    var githubAppAvatar: Data? = nil
    /// Whether Touch ID can be evaluated on this Mac; Allow is disabled otherwise, unless the
    /// request asks for the password.
    var biometryAvailable: Bool = false
    /// Owner clicked Allow; system biometry sheet is (or will be) active.
    var isVerifying: Bool = false
    /// Seeds the 7b confirmation checkbox (render fixtures with the box ticked).
    var initiallyUnderstood: Bool = false
    let onAllow: () -> Void
    let onDeny: () -> Void

    var body: some View {
        if item.request.isBroad {
            BroadGrantApprovalPanel(
                item: item,
                githubAppAvatar: githubAppAvatar,
                biometryAvailable: biometryAvailable,
                isVerifying: isVerifying,
                initiallyUnderstood: initiallyUnderstood,
                onAllow: onAllow,
                onDeny: onDeny
            )
        } else if case .kv = item.request.subject {
            kvBody(item.request)
        } else {
            normalBody
        }
    }

    private var normalBody: some View {
        let request = item.request
        return VStack(spacing: 0) {
            if showsHeader {
                header(owner: request.loginTitleOwner)
            }
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                if request.highRiskSource {
                    HighRiskCautionBanner(sourceName: request.highRiskSourceName)
                }
                AuthorizationBatchMemberList(members: request.batchMembers)
                approvingBlock(request)
                requestBlock(request)
                authorizerRow
            }
            .padding(Theme.Spacing.gutterXL)
            footer
        }
        .modifier(ApprovalPanelSurface())
    }

    private func kvBody(_ request: AuthorizationRequest) -> some View {
        let keys = request.kvRequestedKeys
        return VStack(spacing: 0) {
            if showsHeader {
                header(owner: request.loginTitleOwner)
                    .layoutPriority(1)
            }
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                if request.highRiskSource {
                    HighRiskCautionBanner(sourceName: request.highRiskSourceName)
                        .layoutPriority(1)
                }
                kvRequestTop(request)
                    .layoutPriority(1)
                requestedByBlock(request, showsDivider: false)
                    .layoutPriority(1)
                if !request.batchMembers.isEmpty {
                    Text("Also approving \(SettingsLabelFormatting.sourceCount(request.batchMembers.count))")
                        .font(Theme.Typography.labelSM)
                        .layoutPriority(1)
                }
                Text("Keys (\(String(keys.count)))")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .accessibilityAddTraits(.isHeader)
                    .layoutPriority(1)
                ViewThatFits(in: .vertical) {
                    kvRequestDetails(request)
                        .fixedSize(horizontal: false, vertical: true)
                    VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                        if !keys.isEmpty {
                            Text("Scroll to review this request and its \(String(keys.count)) keys.")
                                .font(Theme.Typography.bodySM)
                                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        ApprovalDetailsScrollView {
                            kvRequestDetails(request)
                        }
                    }
                }
            }
            .padding(.horizontal, Theme.Spacing.gutterXL)
            .padding(.vertical, Theme.Spacing.gutterSM)
            authorizerRow
                .padding(.horizontal, Theme.Spacing.gutterXL)
                .padding(.bottom, Theme.Spacing.gutterMD)
                .layoutPriority(1)
            footer
                .layoutPriority(1)
        }
        .modifier(ApprovalPanelSurface())
        .frame(
            minHeight: Theme.Layout.approvalWindowMinHeight,
            idealHeight: Theme.Layout.approvalWindowDefaultHeight,
            maxHeight: Theme.Layout.approvalWindowDefaultHeight
        )
    }

    private func kvRequestDetails(_ request: AuthorizationRequest) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            kvRequestedKeys(request.kvRequestedKeys)
            AuthorizationBatchMemberList(members: request.batchMembers, scrolls: false)
            if let reason = request.unverifiedReason, !reason.isEmpty {
                ApprovalClientReason(reason: reason)
            }
        }
    }

    @ViewBuilder
    private var authorizerRow: some View {
        if usesPassword { passwordRow } else { touchIDRow }
    }

    // MARK: - Header

    private func header(owner: String) -> some View {
        HStack(spacing: Theme.Spacing.gutterSM) {
            Image(systemName: "lock.shield")
                .font(.system(size: Theme.Layout.approvalHeaderGlyphPointSize))
                .foregroundStyle(Theme.Colors.primary)
            loginHeaderTitle(owner: owner)
            Spacer(minLength: Theme.Spacing.gutterSM)
            TimelineView(.periodic(from: .now, by: 1)) { context in
                let seconds = Int(item.deadline.timeIntervalSince(context.date).rounded(.down))
                Text(UIFormatting.approvalExpiresPromptLabel(secondsRemaining: seconds))
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.primary)
                    .monospacedDigit()
            }
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterMD)
        .background(Theme.Colors.surfaceContainerLow)
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(Theme.Colors.outlineVariant)
                .frame(height: Theme.Layout.hairline)
        }
    }

    /// Local: "Log in to <owner>". Relayed: title + "from <relay>" subtitle.
    @ViewBuilder
    private func loginHeaderTitle(owner: String) -> some View {
        if let relay = item.request.relayHost, !relay.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                Text("Log in to \(owner)")
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .lineLimit(1)
                Text(UIFormatting.loginHeaderFromRelaySubtitle(relay))
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } else {
            Text("Log in to \(owner)")
                .font(Theme.Typography.titleSM)
                .foregroundStyle(Theme.Colors.onSurface)
                .lineLimit(1)
        }
    }

    // MARK: - Coverage and triggering request

    private func requestBlock(_ request: AuthorizationRequest) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
            switch request.subject {
            case .infisical:
                infisicalRequestTop(request)
            case .kubernetes:
                kubernetesRequestTop(request)
            case .r2:
                r2RequestTop(request)
            case .kv:
                kvRequestTop(request)
            case .github:
                githubRequestTop(request)
            }
            requestFacts(request)
        }
        .padding(Theme.Spacing.gutterLG)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.surfaceContainerLow)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }

    @ViewBuilder
    private func requestFacts(_ request: AuthorizationRequest) -> some View {
        requestedByBlock(request)
        if let reason = request.unverifiedReason, !reason.isEmpty {
            ApprovalClientReason(reason: reason)
        }
    }

    @ViewBuilder
    private func approvingBlock(_ request: AuthorizationRequest) -> some View {
        switch request.subject {
        case .infisical:
            infisicalApprovingCard(request)
        case .kubernetes:
            kubernetesApprovingCard(request)
        case .r2:
            r2ApprovingCard(request)
        case .kv:
            EmptyView()
        case .github:
            githubApprovingCard(request)
        }
    }

    private func githubApprovingCard(_ request: AuthorizationRequest) -> some View {
        let normalPermissions = (item.githubCoverage?.permissions ?? PolicyLoader.load(from: .main).normal)
            .mapValues(\.rawValue)
        return VStack(spacing: 0) {
            ApprovalCoverageHeading(
                title: UIFormatting.loginApprovingTitle(ttlSeconds: request.ttlSeconds, owner: request.owner),
                duration: String(localized: "\(String(request.ttlSeconds)) s")
            ) {
                ApprovalGitHubAppIdentity(request: request, avatar: githubAppAvatar)
            }
            hairlineDivider
            approvingRow(
                label: String(localized: "Covers"),
                value: String(localized: "All repositories of \(request.owner)"),
                valueFont: Theme.Typography.labelLG
            )
            if !normalPermissions.isEmpty {
                hairlineDivider
                HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                    Text("Up to")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .padding(.top, Theme.Spacing.gutterXXS)
                    BroadPermissionChips(permissions: normalPermissions, emphasisedKeys: [], showsLevels: true)
                        .frame(maxWidth: .infinity, alignment: .trailing)
                }
                .padding(.horizontal, Theme.Spacing.gutterLG)
                .padding(.vertical, Theme.Spacing.gutterSM)
            }
            coverageFooter
        }
        .modifier(ApprovalCoverageCard())
    }

    private func infisicalApprovingCard(_ request: AuthorizationRequest) -> some View {
        VStack(spacing: 0) {
            ApprovalCoverageHeading(
                title: UIFormatting.loginApprovingTitleInfisical(ttlSeconds: request.ttlSeconds),
                duration: String(localized: "\(String(request.ttlSeconds)) s")
            ) {
                HStack(spacing: Theme.Spacing.gutterSM) {
                    providerBadge(request)
                    CopyableText(
                        request.owner,
                        font: Theme.Typography.labelLG,
                        foreground: Theme.Colors.onSurface
                    )
                    .fixedSize(horizontal: false, vertical: true)
                }
            }
            hairlineDivider
            approvingRow(
                label: String(localized: "Covers"),
                value: UIFormatting.loginInfisicalCoversLine(),
                valueFont: Theme.Typography.labelLG
            )
            if let host = request.infisicalDisplayHost, !host.isEmpty {
                hairlineDivider
                approvingRow(
                    label: String(localized: "Host"),
                    value: host,
                    valueFont: Theme.Typography.monoSM
                )
            }
            coverageFooter
        }
        .modifier(ApprovalCoverageCard())
    }

    private var coverageFooter: some View {
        Text("Requests beyond this ask you again.")
            .font(Theme.Typography.bodySM)
            .foregroundStyle(Theme.Colors.onSurfaceVariant)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterXS)
            .background(Theme.Colors.surfaceContainer)
    }

    /// Kubernetes primary top: TARGET CLUSTER + Asks for chip (/ request-first).
    private func kubernetesRequestTop(_ request: AuthorizationRequest) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                    Text("Target cluster")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .textCase(.uppercase)
                    CopyableText(
                        request.loginTitleOwner,
                        font: Theme.Typography.headlineMD,
                        foreground: Theme.Colors.onSurface
                    )
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                providerBadge(request)
            }
            hairlineDivider
            HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
                Text("Asks for")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .textCase(.uppercase)
                Spacer(minLength: Theme.Spacing.gutterSM)
                Text(UIFormatting.loginAsksForKubernetesToken())
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSecondaryContainer)
                    .padding(.horizontal, Theme.Spacing.gutterSM)
                    .padding(.vertical, Theme.Spacing.gutterXXS)
                    .background(Theme.Colors.secondaryContainer)
                    .clipShape(Capsule())
                    .fixedSize(horizontal: true, vertical: true)
            }
        }
    }

    private func kubernetesApprovingCard(_ request: AuthorizationRequest) -> some View {
        let namespace = request.kubernetesNamespace ?? ""
        let serviceAccount = request.kubernetesServiceAccount ?? ""
        return VStack(spacing: 0) {
            Text(UIFormatting.loginApprovingTitleKubernetes(ttlSeconds: request.ttlSeconds))
                .font(Theme.Typography.labelLG)
                .foregroundStyle(Theme.Colors.onSurface)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, Theme.Spacing.gutterLG)
                .padding(.vertical, Theme.Spacing.gutterSM)
                .overlay(alignment: .bottom) {
                    Rectangle()
                        .fill(Theme.Colors.outlineVariant)
                        .frame(height: Theme.Layout.hairline)
                }
            approvingRow(
                label: String(localized: "Covers"),
                value: UIFormatting.loginKubernetesCoversLine(
                    namespace: namespace,
                    serviceAccount: serviceAccount
                ),
                valueFont: Theme.Typography.bodySM
            )
            if let host = request.kubernetesServerHost, !host.isEmpty {
                Divider().overlay(Theme.Colors.outlineVariant)
                approvingRow(
                    label: String(localized: "Server"),
                    value: host,
                    valueFont: Theme.Typography.monoSM
                )
            }
            Divider().overlay(Theme.Colors.outlineVariant)
            approvingRow(
                label: String(localized: "Valid for"),
                value: String(localized: "\(String(request.ttlSeconds)) s"),
                valueFont: Theme.Typography.bodySM
            )
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.surfaceContainerLow)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }

    /// R2 primary top: TARGET PROFILE + Asks for chip (/ request-first).
    private func r2RequestTop(_ request: AuthorizationRequest) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                    Text("Target profile")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .textCase(.uppercase)
                    CopyableText(
                        request.loginTitleOwner,
                        font: Theme.Typography.headlineMD,
                        foreground: Theme.Colors.onSurface
                    )
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                providerBadge(request)
            }
            hairlineDivider
            HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
                Text("Asks for")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .textCase(.uppercase)
                Spacer(minLength: Theme.Spacing.gutterSM)
                Text(UIFormatting.loginAsksForR2Credential())
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSecondaryContainer)
                    .padding(.horizontal, Theme.Spacing.gutterSM)
                    .padding(.vertical, Theme.Spacing.gutterXXS)
                    .background(Theme.Colors.secondaryContainer)
                    .clipShape(Capsule())
                    .fixedSize(horizontal: true, vertical: true)
            }
        }
    }

    private func r2ApprovingCard(_ request: AuthorizationRequest) -> some View {
        return VStack(spacing: 0) {
            Text(UIFormatting.loginApprovingTitleR2(ttlSeconds: request.ttlSeconds))
                .font(Theme.Typography.labelLG)
                .foregroundStyle(Theme.Colors.onSurface)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, Theme.Spacing.gutterLG)
                .padding(.vertical, Theme.Spacing.gutterSM)
                .overlay(alignment: .bottom) {
                    Rectangle()
                        .fill(Theme.Colors.outlineVariant)
                        .frame(height: Theme.Layout.hairline)
                }
            approvingRow(
                label: String(localized: "Valid for"),
                value: String(localized: "\(String(request.ttlSeconds)) s"),
                valueFont: Theme.Typography.bodySM
            )
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.surfaceContainerLow)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }

    /// KV source name and UID, pinned above the requested key names.
    private func kvRequestTop(_ request: AuthorizationRequest) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                    Text("Target KV source")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .textCase(.uppercase)
                    CopyableText(
                        request.loginTitleOwner,
                        font: Theme.Typography.headlineMD,
                        foreground: Theme.Colors.onSurface
                    )
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                providerBadge(request)
            }
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.gutterMD) {
                Text("UID")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .textCase(.uppercase)
                CopyableText(request.kvUID ?? "")
                Spacer(minLength: Theme.Spacing.gutterSM)
                Text("Valid for")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                Text("\(String(request.ttlSeconds)) s")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .accessibilityIdentifier("approval-grant-lifetime-value")
            }
        }
    }

    @ViewBuilder
    private func kvRequestedKeys(_ keys: [String]) -> some View {
        if keys.isEmpty {
            Text(UIFormatting.kvRequestedKeysLine(keys))
                .font(Theme.Typography.monoSM)
                .foregroundStyle(Theme.Colors.onSurface)
        } else {
            ChipFlowLayout(spacing: Theme.Spacing.gutterSM, alignment: .leading, wrapsOversizedItems: true) {
                ForEach(Array(keys.enumerated()), id: \.offset) { _, key in
                    CopyableText(key)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    @ViewBuilder
    private func providerBadge(_ request: AuthorizationRequest) -> some View {
        Group {
            switch request.subject {
            case .infisical:
                Text("Infisical")
            case .kubernetes:
                Text("Kubernetes")
            case .r2:
                Text("AWS")
            case .kv:
                Text("KV")
            case .github:
                Text("GitHub")
            }
        }
        .font(Theme.Typography.labelSM)
        .foregroundStyle(Theme.Colors.onPrimary)
        .padding(.horizontal, Theme.Spacing.gutterSM)
        .padding(.vertical, Theme.Spacing.gutterXXS)
        .background(Theme.Colors.primary)
        .clipShape(Capsule())
    }

    private func githubRequestTop(_ request: AuthorizationRequest) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            ApprovalGitHubTrigger(request: request)
            asksForChipRow(request)
        }
    }

    private func infisicalRequestTop(_ request: AuthorizationRequest) -> some View {
        approvingRow(
            label: String(localized: "Triggered by"),
            value: UIFormatting.loginAsksForInfisicalToken(),
            valueFont: Theme.Typography.bodySM
        )
        .padding(.horizontal, -Theme.Spacing.gutterLG)
    }

    /// Label left, one chip flow right (permission chips; repos live in the headline).
    @ViewBuilder
    private func asksForChipRow(_ request: AuthorizationRequest) -> some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            Text("Permissions")
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .textCase(.uppercase)
            Spacer(minLength: Theme.Spacing.gutterSM)
            AsksForChipFlow(permissions: request.permissions)
        }
    }

    /// Quiet "Requested by <agent> (<client>)" + mono path; relay chip when present.
    private func requestedByBlock(_ request: AuthorizationRequest, showsDivider: Bool = true) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
            if showsDivider { hairlineDivider }
            HStack(alignment: .center, spacing: Theme.Spacing.gutterSM) {
                Text(
                    UIFormatting.loginRequestedByLine(
                        product: request.clientProduct,
                        clientName: request.clientName
                    )
                )
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: Theme.Spacing.gutterSM)
                if let relayHost = request.relayHost, !relayHost.isEmpty {
                    HStack(spacing: Theme.Spacing.gutterXS) {
                        Image(systemName: "laptopcomputer")
                            .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                            .foregroundStyle(Theme.Colors.primary)
                        Text(UIFormatting.relayedFromLine(relayHost))
                            .font(Theme.Typography.labelSM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                            .lineLimit(1)
                    }
                    .padding(.horizontal, Theme.Spacing.gutterSM)
                    .padding(.vertical, Theme.Spacing.gutterXXS)
                    .background(Theme.Colors.surfaceContainer)
                    .overlay(
                        Capsule()
                            .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                    )
                    .clipShape(Capsule())
                }
            }
            if !request.processChain.isEmpty {
                Text(request.processChain)
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .lineLimit(2)
            }
        }
    }

    private var hairlineDivider: some View {
        Rectangle()
            .fill(Theme.Colors.outlineVariant)
            .frame(height: Theme.Layout.hairline)
            .frame(maxWidth: .infinity)
    }

    private func approvingRow(
        label: String,
        value: String,
        valueFont: Font
    ) -> some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            Text(label)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
            Spacer(minLength: Theme.Spacing.gutterSM)
            Text(value)
                .font(valueFont)
                .foregroundStyle(Theme.Colors.onSurface)
                .multilineTextAlignment(.trailing)
                .lineLimit(3)
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterXS)
    }

    // MARK: - Authorizer variants

    /// Paused: "Prompt Touch ID" (= Allow). Verifying: listening look; button hidden (nothing to
    /// press — Pause / Re-prompt is not built).
    private var touchIDRow: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            ZStack {
                Circle()
                    .fill(Theme.Colors.approvalBiometryCircleFill)
                    .frame(
                        width: Theme.Layout.approvalBiometryCircle,
                        height: Theme.Layout.approvalBiometryCircle
                    )
                Image(systemName: "touchid")
                    .font(.system(size: Theme.Layout.approvalBiometryGlyphPointSize))
                    .foregroundStyle(isVerifying ? Theme.Colors.error : Theme.Colors.primary)
            }
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                Text(
                    isVerifying
                        ? "Touch ID listening — rest finger to approve"
                        : "Touch ID paused — click to prompt"
                )
                .font(Theme.Typography.titleSM)
                .foregroundStyle(Theme.Colors.onSurface)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
                Text(
                    UIFormatting.approvalTouchIDDescription(
                        ttlSeconds: item.request.ttlSeconds,
                        owner: item.request.owner
                    )
                )
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if !isVerifying {
                Button(action: onAllow) {
                    HStack(spacing: Theme.Spacing.gutterXS) {
                        Image(systemName: "touchid")
                            .font(.system(size: Theme.Layout.approvalPromptGlyphPointSize))
                        Text("Prompt Touch ID")
                            .font(Theme.Typography.labelLG)
                            .lineLimit(1)
                    }
                    .foregroundStyle(Theme.Colors.approvalPromptOnFill)
                    .padding(.horizontal, Theme.Spacing.gutterMD)
                    .padding(.vertical, Theme.Spacing.gutterXS)
                    .background(Theme.Colors.approvalPromptFill)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                    .opacity(biometryAvailable ? 1 : 0.45)
                }
                .buttonStyle(.plain)
                .fixedSize()
                .disabled(!biometryAvailable)
            }
        }
        .padding(Theme.Spacing.gutterMD)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.card)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.primary, lineWidth: Theme.Layout.hairline)
        )
    }

    private var usesPassword: Bool { item.request.factor == .password }

    /// `touchIDRow` for a password-approved GitHub App: same states, the password's words.
    private var passwordRow: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            ZStack {
                Circle()
                    .fill(Theme.Colors.approvalBiometryCircleFill)
                    .frame(
                        width: Theme.Layout.approvalBiometryCircle,
                        height: Theme.Layout.approvalBiometryCircle
                    )
                Image(systemName: "key.fill")
                    .font(.system(size: Theme.Layout.approvalBiometryGlyphPointSize))
                    .foregroundStyle(isVerifying ? Theme.Colors.error : Theme.Colors.primary)
            }
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                Text(
                    isVerifying
                        ? "Password prompt open — type it to approve"
                        : "Password approval — click to prompt"
                )
                .font(Theme.Typography.titleSM)
                .foregroundStyle(Theme.Colors.onSurface)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
                Text(
                    UIFormatting.approvalTouchIDDescription(
                        ttlSeconds: item.request.ttlSeconds,
                        owner: item.request.owner
                    )
                )
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if !isVerifying {
                Button(action: onAllow) {
                    HStack(spacing: Theme.Spacing.gutterXS) {
                        Image(systemName: "key.fill")
                            .font(.system(size: Theme.Layout.approvalPromptGlyphPointSize))
                        Text("Prompt Password")
                            .font(Theme.Typography.labelLG)
                            .lineLimit(1)
                    }
                    .foregroundStyle(Theme.Colors.approvalPromptOnFill)
                    .padding(.horizontal, Theme.Spacing.gutterMD)
                    .padding(.vertical, Theme.Spacing.gutterXS)
                    .background(Theme.Colors.approvalPromptFill)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                }
                .buttonStyle(.plain)
                .fixedSize()
            }
        }
        .padding(Theme.Spacing.gutterMD)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.card)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.primary, lineWidth: Theme.Layout.hairline)
        )
    }

    // MARK: - Footer

    private var footer: some View {
        HStack(spacing: Theme.Spacing.gutterSM) {
            Text(UIFormatting.approvalAutoDenyText(secondsRemaining: 0))
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
            Spacer(minLength: Theme.Spacing.gutterSM)
            Button(action: onDeny) {
                Text("Deny Request")
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.error)
                    .padding(.horizontal, Theme.Spacing.gutterLG)
                    .padding(.vertical, Theme.Spacing.gutterXS)
                    .background(Theme.Colors.approvalDenyFill)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                            .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                    )
            }
            .buttonStyle(.plain)
            .keyboardShortcut(.cancelAction)
            .disabled(isVerifying)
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
}

private struct ApprovalPanelSurface: ViewModifier {
    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
        content
            .background(Theme.Colors.surface)
            .clipShape(shape)
            .overlay(shape.stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline))
    }
}

private struct ApprovalDetailsScrollView<Content: View>: View {
    @ViewBuilder let content: Content
    @State private var geometry: ScrollGeometry?
    @State private var position = ScrollPosition()

    var body: some View {
        ScrollView {
            content.frame(maxWidth: .infinity, alignment: .leading)
        }
        .scrollIndicators(.never)
        .scrollPosition($position)
        .onScrollGeometryChange(for: ScrollGeometry.self) { $0 } action: { _, value in
            geometry = value
        }
        .padding(.trailing, Theme.Spacing.gutterMD)
        .overlay(alignment: .trailing) {
            // SwiftUI's visible indicator still follows macOS's auto-hide preference.
            GeometryReader { proxy in
                let viewport = proxy.size.height
                let fullHeight = max(viewport, geometry?.contentSize.height ?? viewport)
                let travel = max(fullHeight - viewport, 0)
                let thumbHeight = min(viewport, max(Theme.Spacing.gutterMD, viewport * viewport / max(fullHeight, 1)))
                let thumbTravel = viewport - thumbHeight
                let offset = min(max(geometry?.contentOffset.y ?? 0, 0), travel)
                let fraction = travel > 0 ? offset / travel : 0
                ZStack(alignment: .top) {
                    Capsule().fill(Theme.Colors.outlineVariant)
                    Capsule()
                        .fill(Theme.Colors.outline)
                        .frame(height: thumbHeight)
                        .offset(y: thumbTravel * fraction)
                }
                .contentShape(Rectangle())
                .gesture(DragGesture(minimumDistance: 0).onChanged { value in
                    guard thumbTravel > 0 else { return }
                    let fraction = min(max((value.location.y - thumbHeight / 2) / thumbTravel, 0), 1)
                    position.scrollTo(y: fraction * travel)
                })
            }
            .frame(width: Theme.Spacing.gutterSM)
            .accessibilityHidden(true)
        }
    }
}

struct AuthorizationBatchMemberList: View {
    let members: [AuthorizationBatchMember]
    var scrolls = true

    var body: some View {
        if !members.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                Text("Also approving")
                    .font(Theme.Typography.labelSM)
                Group {
                    if scrolls {
                        ScrollView { memberRows }.frame(maxHeight: 120)
                    } else {
                        memberRows
                    }
                }
                .accessibilityLabel("Additional approved sources")
            }
            .padding(Theme.Spacing.gutterMD)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.Colors.surfaceContainerLow)
        }
    }

    private var memberRows: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            ForEach(members) { member in
                HStack {
                    Text("\(member.label) · \(Self.sourceType(member.subject))")
                    Spacer(minLength: Theme.Spacing.gutterSM)
                    Text(member.highRisk ? "High risk" : "Ordinary")
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                }
                .font(Theme.Typography.bodySM)
            }
        }
    }

    private static func sourceType(_ subject: GrantSubject) -> String {
        switch subject {
        case .kv: "KV"
        case .r2: "AWS"
        case .infisical: "Infisical"
        case .kubernetes: "Kubernetes"
        default: "GitHub"
        }
    }
}

// MARK: - Permission chips (shared with grants window via this file)

/// Flow wrap like Stitch `flex-wrap justify-end`: chips share a row until width runs out.
/// Reports the width the chips actually use so an HStack neighbour is not pushed into a column.
struct ChipFlowLayout: Layout {
    let spacing: CGFloat
    var alignment: HorizontalAlignment = .trailing
    var wrapsOversizedItems = false

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let layoutWidth = flowWidth(for: proposal.width)
        let rows = arrange(width: layoutWidth, subviews: subviews)
        let contentWidth = rows.map(\.width).max() ?? 0
        let height = rows.map(\.height).reduce(0, +) + spacing * CGFloat(max(rows.count - 1, 0))
        return CGSize(width: contentWidth, height: height)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var y = bounds.minY
        for row in arrange(width: bounds.width, subviews: subviews) {
            var x = alignment == .leading ? bounds.minX : bounds.maxX - row.width
            for index in row.indices {
                let size = itemSize(subviews[index], maxWidth: bounds.width)
                subviews[index].place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
                x += size.width + spacing
            }
            y += row.height + spacing
        }
    }

    private func itemSize(_ subview: LayoutSubview, maxWidth: CGFloat) -> CGSize {
        let ideal = subview.sizeThatFits(.unspecified)
        guard wrapsOversizedItems, ideal.width > maxWidth else { return ideal }
        return subview.sizeThatFits(ProposedViewSize(width: maxWidth, height: nil))
    }

    private func flowWidth(for proposed: CGFloat?) -> CGFloat {
        if let proposed, proposed.isFinite, proposed > 0 {
            return proposed
        }
        return .infinity
    }

    private struct Row {
        var indices: [Int] = []
        var width: CGFloat = 0
        var height: CGFloat = 0
    }

    private func arrange(width maxWidth: CGFloat, subviews: Subviews) -> [Row] {
        var rows: [Row] = []
        var current = Row()
        for index in subviews.indices {
            let size = itemSize(subviews[index], maxWidth: maxWidth)
            let needed = current.indices.isEmpty ? size.width : current.width + spacing + size.width
            if !current.indices.isEmpty && needed > maxWidth {
                rows.append(current)
                current = Row()
            }
            current.width = current.indices.isEmpty ? size.width : current.width + spacing + size.width
            current.height = max(current.height, size.height)
            current.indices.append(index)
        }
        if !current.indices.isEmpty { rows.append(current) }
        return rows
    }
}

struct FlowPermissionChips: View {
    let permissions: [String: String]

    var body: some View {
        ChipFlowLayout(spacing: Theme.Spacing.gutterXS) {
            ForEach(permissions.keys.sorted(), id: \.self) { key in
                Text(UIFormatting.permissionChipText(name: key, level: permissions[key] ?? ""))
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSecondaryContainer)
                    .padding(.horizontal, Theme.Spacing.gutterSM)
                    .padding(.vertical, Theme.Spacing.gutterXXS)
                    .background(Theme.Colors.secondaryContainer)
                    .clipShape(Capsule())
                    .fixedSize(horizontal: true, vertical: true)
            }
        }
    }
}

/// One flow for the login PERMISSIONS row: permission chips, or "default permissions".
struct AsksForChipFlow: View {
    let permissions: [String: String]

    var body: some View {
        ChipFlowLayout(spacing: Theme.Spacing.gutterXS) {
            if permissions.isEmpty {
                Text(String(localized: "default permissions"))
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSecondaryContainer)
                    .padding(.horizontal, Theme.Spacing.gutterSM)
                    .padding(.vertical, Theme.Spacing.gutterXXS)
                    .background(Theme.Colors.secondaryContainer)
                    .clipShape(Capsule())
                    .fixedSize(horizontal: true, vertical: true)
            } else {
                ForEach(permissions.keys.sorted(), id: \.self) { key in
                    Text(UIFormatting.permissionChipText(name: key, level: permissions[key] ?? ""))
                        .font(Theme.Typography.monoSM)
                        .foregroundStyle(Theme.Colors.onSecondaryContainer)
                        .padding(.horizontal, Theme.Spacing.gutterSM)
                        .padding(.vertical, Theme.Spacing.gutterXXS)
                        .background(Theme.Colors.secondaryContainer)
                        .clipShape(Capsule())
                        .fixedSize(horizontal: true, vertical: true)
                }
            }
        }
    }
}

/// Repository / bare-name chips (grant detail and callers that still need name chips).
struct FlowNameChips: View {
    let names: [String]

    var body: some View {
        ChipFlowLayout(spacing: Theme.Spacing.gutterXS) {
            ForEach(names, id: \.self) { name in
                Text(name)
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSecondaryContainer)
                    .padding(.horizontal, Theme.Spacing.gutterSM)
                    .padding(.vertical, Theme.Spacing.gutterXXS)
                    .background(Theme.Colors.secondaryContainer)
                    .clipShape(Capsule())
                    .fixedSize(horizontal: true, vertical: true)
            }
        }
    }
}

/// Identity captured by the broker for the pending request; a deferred choice has no app avatar.
struct ApprovalGitHubAppIdentity: View {
    let request: AuthorizationRequest
    let avatar: Data?

    private var displayName: String {
        if let alias = request.appAlias, !alias.isEmpty { return alias }
        if request.appID != nil { return String(localized: "No alias") }
        return String(localized: "chosen at first token")
    }

    var body: some View {
        HStack(spacing: Theme.Spacing.gutterXS) {
            GitHubAppAvatarMark(data: request.appID == nil ? nil : avatar, side: Theme.Layout.githubAppAvatarSide)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                Text("GitHub App")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                Text(displayName)
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .lineLimit(2)
            }
        }
        .accessibilityElement(children: .combine)
    }
}

struct ApprovalGitHubTrigger: View {
    let request: AuthorizationRequest

    var body: some View {
        let headline = UIFormatting.loginTargetRepositoryHeadline(owner: request.owner, repositories: request.repositories)
        return LabeledContent {
            VStack(alignment: .trailing, spacing: Theme.Spacing.gutterXXS) {
                Text(headline.title)
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                if let subtitle = headline.subtitle {
                    Text(subtitle)
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                }
            }
            .multilineTextAlignment(.trailing)
        } label: {
            Text("Triggered by")
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
        }
    }
}

struct ApprovalCoverageHeading<Source: View>: View {
    let title: String
    let duration: String
    @ViewBuilder let source: () -> Source

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(alignment: .top, spacing: Theme.Spacing.gutterSM) {
                Text("What approving grants")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                Spacer(minLength: Theme.Spacing.gutterXS)
                LabeledContent("Valid for") {
                    Text(duration)
                        .font(Theme.Typography.labelLG)
                        .foregroundStyle(Theme.Colors.onPrimary)
                        .monospacedDigit()
                        .padding(.horizontal, Theme.Spacing.gutterSM)
                        .padding(.vertical, Theme.Spacing.gutterXXS)
                        .background(Theme.Colors.primary)
                        .clipShape(Capsule())
                }
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .fixedSize(horizontal: true, vertical: false)
            }
            Text(title)
                .font(Theme.Typography.headlineMD)
                .foregroundStyle(Theme.Colors.onSurface)
                .fixedSize(horizontal: false, vertical: true)
            source()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(Theme.Spacing.gutterLG)
    }
}

struct ApprovalCoverageCard: ViewModifier {
    func body(content: Content) -> some View {
        content
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.Colors.card)
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                    .stroke(Theme.Colors.primary, lineWidth: Theme.Layout.hairline)
            )
    }
}

struct ApprovalClientReason: View {
    let reason: String

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            HStack {
                Text("Why (client-supplied reason)")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                Spacer(minLength: Theme.Spacing.gutterSM)
                Text("Unknown")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onWarningContainer)
                    .padding(.horizontal, Theme.Spacing.gutterSM)
                    .padding(.vertical, Theme.Spacing.gutterXXS)
                    .background(Theme.Colors.warningContainer)
                    .clipShape(Capsule())
            }
            Text(verbatim: "“\(reason)”")
                .font(Theme.Typography.bodyMD)
                .foregroundStyle(Theme.Colors.onSurface)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(Theme.Spacing.gutterMD)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.surfaceContainerLow)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }
}
