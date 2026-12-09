import SwiftUI

/// Stitch screen 7 login sheet (/ request-first redraw). Empty `broadReasons` → login
/// for the owner at the bundled normal tier; non-empty → ``BroadGrantApprovalPanel`` (7b). The
/// agent's request is the primary block; what approving covers is secondary. Allow starts
/// biometry via `ApprovalStartGate`; Deny cancels. A grant is verified only after
/// `evaluatePolicy` (or the phone) succeeds — never by the button alone.
struct AuthorizationRequestPanel: View {
    let item: PendingAuthorizationSummary
    let bindingCode: String?
    /// Window chrome header; false in the main grants list (section title already names it).
    var showsHeader: Bool = true
    /// When true, the Touch ID Allow button is shown even alongside a phone waiting block.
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
                bindingCode: bindingCode,
                biometryAvailable: biometryAvailable,
                isVerifying: isVerifying,
                initiallyUnderstood: initiallyUnderstood,
                onAllow: onAllow,
                onDeny: onDeny
            )
        } else {
            normalBody
        }
    }

    private var normalBody: some View {
        let request = item.request
        let phonePath = !request.requiresLocalBiometry && (bindingCode.map { !$0.isEmpty } ?? false)
        return VStack(spacing: 0) {
            if showsHeader {
                header(phonePath: phonePath, owner: request.loginTitleOwner)
            }
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                requestBlock(request)
                approvingBlock(request)
                if phonePath, let bindingCode {
                    phoneAuthorizer(code: bindingCode)
                    if biometryAvailable {
                        touchIDRow
                    }
                } else {
                    touchIDRow
                }
            }
            .padding(Theme.Spacing.gutterXL)
            footer
        }
        .background(Theme.Colors.surface)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }

    // MARK: - Header

    private func header(phonePath: Bool, owner: String) -> some View {
        HStack(spacing: Theme.Spacing.gutterSM) {
            Image(systemName: phonePath ? "iphone" : "lock.shield")
                .font(.system(size: Theme.Layout.approvalHeaderGlyphPointSize))
                .foregroundStyle(Theme.Colors.primary)
            loginHeaderTitle(phonePath: phonePath, owner: owner)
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
    private func loginHeaderTitle(phonePath: Bool, owner: String) -> some View {
        if phonePath {
            Text("Approve on Paired iPhone")
                .font(Theme.Typography.titleSM)
                .foregroundStyle(Theme.Colors.onSurface)
                .lineLimit(1)
        } else if let relay = item.request.relayHost, !relay.isEmpty {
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

    // MARK: - Request (primary) / approving (secondary)

    /// Strongest block: target + permissions/asks + who asks (/ Stitch 7).
    private func requestBlock(_ request: AuthorizationRequest) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
            switch request.subject {
            case .infisical:
                infisicalRequestTop(request)
            case .kubernetes:
                kubernetesRequestTop(request)
            case .r2:
                r2RequestTop(request)
            case .wallet:
                walletRequestTop(request)
            case .kv:
                kvRequestTop(request)
            case .github:
                githubRequestTop(request)
            }
            requestedByBlock(request)
            if let reason = request.unverifiedReason, !reason.isEmpty {
                reasonBlock(reason)
            }
        }
        .padding(Theme.Spacing.gutterLG)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.surfaceContainerLowest)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.outline, lineWidth: Theme.Layout.hairline)
        )
    }

    /// Calmer than the request: what the login will cover once approved.
    @ViewBuilder
    private func approvingBlock(_ request: AuthorizationRequest) -> some View {
        switch request.subject {
        case .infisical:
            infisicalApprovingCard(request)
        case .kubernetes:
            kubernetesApprovingCard(request)
        case .r2:
            r2ApprovingCard(request)
        case .wallet:
            walletApprovingCard(request)
        case .kv:
            kvApprovingCard(request)
        case .github:
            githubApprovingCard(request)
        }
    }

    private func githubApprovingCard(_ request: AuthorizationRequest) -> some View {
        let normalPermissions = Dictionary(
            uniqueKeysWithValues: PolicyLoader.load(from: .main).normal.map {
                ($0.key, $0.value.rawValue)
            }
        )
        return VStack(spacing: 0) {
            Text(UIFormatting.loginApprovingTitle(ttlHours: request.ttlHours, owner: request.owner))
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
                value: String(localized: "All repositories of \(request.owner)"),
                valueFont: Theme.Typography.bodySM
            )
            if !normalPermissions.isEmpty {
                Divider().overlay(Theme.Colors.outlineVariant)
                HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                    Text("Up to")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .padding(.top, Theme.Spacing.gutterXXS)
                    QuietFlowPermissionChips(permissions: normalPermissions)
                        .frame(maxWidth: .infinity, alignment: .trailing)
                }
                .padding(.horizontal, Theme.Spacing.gutterLG)
                .padding(.vertical, Theme.Spacing.gutterSM)
            }
            Divider().overlay(Theme.Colors.outlineVariant)
            approvingRow(
                label: String(localized: "Valid for"),
                value: String(localized: "\(String(request.ttlHours)) h"),
                valueFont: Theme.Typography.bodySM
            )
            Divider().overlay(Theme.Colors.outlineVariant)
            approvingRow(
                label: String(localized: "GitHub App"),
                value: appDisplayLine(request) ?? String(localized: "chosen at first token"),
                valueFont: Theme.Typography.bodySM,
                valueColor: Theme.Colors.onSurfaceVariant
            )
            Text(String(localized: "Requests beyond this ask you again."))
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, Theme.Spacing.gutterLG)
                .padding(.vertical, Theme.Spacing.gutterXS)
                .background(Theme.Colors.surfaceContainer)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.surfaceContainerLow)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }

    private func infisicalApprovingCard(_ request: AuthorizationRequest) -> some View {
        VStack(spacing: 0) {
            Text(UIFormatting.loginApprovingTitleInfisical(ttlHours: request.ttlHours))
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
                value: UIFormatting.loginInfisicalCoversLine(),
                valueFont: Theme.Typography.bodySM
            )
            if let host = request.infisicalDisplayHost, !host.isEmpty {
                Divider().overlay(Theme.Colors.outlineVariant)
                approvingRow(
                    label: String(localized: "Host"),
                    value: host,
                    valueFont: Theme.Typography.monoSM
                )
            }
            Divider().overlay(Theme.Colors.outlineVariant)
            approvingRow(
                label: String(localized: "Valid for"),
                value: String(localized: "\(String(request.ttlHours)) h"),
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

    /// Kubernetes primary top: TARGET CLUSTER + Asks for chip (/ request-first).
    private func kubernetesRequestTop(_ request: AuthorizationRequest) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                    Text("Target cluster")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .textCase(.uppercase)
                    Text(request.loginTitleOwner)
                        .font(Theme.Typography.headlineMD)
                        .foregroundStyle(Theme.Colors.onSurface)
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
            Text(UIFormatting.loginApprovingTitleKubernetes(ttlHours: request.ttlHours))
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
                value: String(localized: "\(String(request.ttlHours)) h"),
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
                    Text(request.loginTitleOwner)
                        .font(Theme.Typography.headlineMD)
                        .foregroundStyle(Theme.Colors.onSurface)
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
        let minutes = request.ttlMinutes ?? R2CredentialMinutes.defaultMinutes
        return VStack(spacing: 0) {
            Text(UIFormatting.loginApprovingTitleR2(ttlMinutes: minutes))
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
                value: String(localized: "\(String(minutes)) min"),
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

    private func walletRequestTop(_ request: AuthorizationRequest) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                    Text("Target wallet")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .textCase(.uppercase)
                    Text(request.loginTitleOwner)
                        .font(Theme.Typography.headlineMD)
                        .foregroundStyle(Theme.Colors.onSurface)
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
                Text(UIFormatting.loginAsksForWallet())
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

    private func walletApprovingCard(_ request: AuthorizationRequest) -> some View {
        VStack(spacing: 0) {
            Text(UIFormatting.loginApprovingTitleWallet(ttlHours: request.ttlHours))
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
                value: String(localized: "\(String(request.ttlHours)) h"),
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

    /// KV primary top: source name, uid and the key names this call asks for. Names only;
    /// the sheet never holds a value.
    private func kvRequestTop(_ request: AuthorizationRequest) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                    Text("Target KV source")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .textCase(.uppercase)
                    Text(request.loginTitleOwner)
                        .font(Theme.Typography.headlineMD)
                        .foregroundStyle(Theme.Colors.onSurface)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                providerBadge(request)
            }
            hairlineDivider
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.gutterMD) {
                Text("UID")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .textCase(.uppercase)
                Spacer(minLength: Theme.Spacing.gutterSM)
                Text(verbatim: request.kvUID ?? "")
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .textSelection(.enabled)
            }
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.gutterMD) {
                Text("Keys")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .textCase(.uppercase)
                Spacer(minLength: Theme.Spacing.gutterSM)
                Text(verbatim: UIFormatting.kvRequestedKeysLine(request.kvRequestedKeys))
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .multilineTextAlignment(.trailing)
                    .lineLimit(6)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func kvApprovingCard(_ request: AuthorizationRequest) -> some View {
        VStack(spacing: 0) {
            Text(UIFormatting.loginApprovingTitleKV(ttlHours: request.ttlHours))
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
                value: String(localized: "\(String(request.ttlHours)) h"),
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
            case .wallet:
                Text("Wallet")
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

    /// GitHub primary top: TARGET REPOSITORY headline + PERMISSIONS chips.
    private func githubRequestTop(_ request: AuthorizationRequest) -> some View {
        let headline = UIFormatting.loginTargetRepositoryHeadline(
            owner: request.owner,
            repositories: request.repositories
        )
        return VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                    Text("Target repository")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .textCase(.uppercase)
                    Text(headline.title)
                        .font(Theme.Typography.headlineMD)
                        .foregroundStyle(Theme.Colors.onSurface)
                        .fixedSize(horizontal: false, vertical: true)
                    if let subtitle = headline.subtitle {
                        Text(subtitle)
                            .font(Theme.Typography.bodySM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                providerBadge(request)
            }
            hairlineDivider
            asksForChipRow(request)
        }
    }

    /// Infisical primary top: TARGET IDENTITY + Asks for chip on one row.
    private func infisicalRequestTop(_ request: AuthorizationRequest) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                    Text("Target identity")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .textCase(.uppercase)
                    Text(request.loginTitleOwner)
                        .font(Theme.Typography.headlineMD)
                        .foregroundStyle(Theme.Colors.onSurface)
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
                Text(UIFormatting.loginAsksForInfisicalToken())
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
    private func requestedByBlock(_ request: AuthorizationRequest) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
            hairlineDivider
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

    /// Alias only — prompt forbids App ids.
    private func appDisplayLine(_ request: AuthorizationRequest) -> String? {
        if let alias = request.appAlias, !alias.isEmpty { return alias }
        return nil
    }

    private func approvingRow(
        label: String,
        value: String,
        valueFont: Font,
        valueColor: Color = Theme.Colors.onSurface
    ) -> some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            Text(label)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
            Spacer(minLength: Theme.Spacing.gutterSM)
            Text(value)
                .font(valueFont)
                .foregroundStyle(valueColor)
                .multilineTextAlignment(.trailing)
                .lineLimit(3)
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterXS)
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
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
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
                Text(
                    UIFormatting.approvalTouchIDDescription(
                        ttlHours: item.request.ttlHours,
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

// MARK: - Permission chips (shared with grants window via this file)

/// Flow wrap like Stitch `flex-wrap justify-end`: chips share a row until width runs out.
/// Reports the width the chips actually use so an HStack neighbour is not pushed into a column.
struct ChipFlowLayout: Layout {
    let spacing: CGFloat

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
            // justify-end: each row packs to the trailing edge.
            var x = bounds.maxX - row.width
            for index in row.indices {
                let size = subviews[index].sizeThatFits(.unspecified)
                subviews[index].place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
                x += size.width + spacing
            }
            y += row.height + spacing
        }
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
            let size = subviews[index].sizeThatFits(.unspecified)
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

/// Normal-tier chips in the approving block: quieter than request chips.
struct QuietFlowPermissionChips: View {
    let permissions: [String: String]

    var body: some View {
        ChipFlowLayout(spacing: Theme.Spacing.gutterXS) {
            ForEach(permissions.keys.sorted(), id: \.self) { key in
                Text(UIFormatting.permissionChipText(name: key, level: permissions[key] ?? ""))
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .padding(.horizontal, Theme.Spacing.gutterSM)
                    .padding(.vertical, Theme.Spacing.gutterXXS)
                    .background(Theme.Colors.surfaceContainer)
                    .overlay(
                        Capsule()
                            .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                    )
                    .clipShape(Capsule())
                    .fixedSize(horizontal: true, vertical: true)
            }
        }
    }
}
