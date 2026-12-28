import SwiftUI

/// Mac filter for LIVE GRANTS / Recent Requests (/ Stitch 2e). Shown only when ≥ 1 relay is paired.
enum GrantsMacFilter: Hashable {
    case all
    case thisMac
    case relay(UUID)

    /// Whether a grant / recent-request `host` token passes this filter.
    /// This Mac = `host == nil` only; a set but unpaired host is not This Mac.
    func matches(host: String?) -> Bool {
        switch self {
        case .all:
            return true
        case .thisMac:
            return host == nil
        case .relay(let id):
            guard let host, let hostID = UUID(uuidString: host) else { return false }
            return hostID == id
        }
    }

    /// Resolve a host token against the current paired list.
    static func hostLabel(host: String?, pairedRelays: [PairedRelay]) -> GrantsHostLabel {
        guard let host, !host.isEmpty else { return .thisMac }
        guard let id = UUID(uuidString: host) else { return .removedMac }
        if let name = pairedRelays.first(where: { $0.relayID == id })?.name {
            return .relay(name)
        }
        return .removedMac
    }
}

/// Where a grant / recent request ran: this Mac, a named paired relay, or a host no longer paired.
enum GrantsHostLabel: Equatable {
    case thisMac
    case relay(String)
    case removedMac
}

/// Main window: title chrome, status strip, pending authorizations, live grants, relay Macs, recent, End All.
/// Visual tokens from ``Theme`` (Stitch design system). View layer only.
struct GrantsWindowView: View {
    let grantsModel: GrantsModel
    let vault: Vault
    let relayHost: GateRelayHost
    let historyStore: HistoryStore
    /// One mode per source of another kind than GitHub.
    let otherSourceModes: () -> [VaultAtRestMode]
    /// Set in mixed mode: the window then shows the paired gate and forwarded requests too.
    var relayClientHost: RelayClientHost? = nil
    @Environment(\.openSettings) private var openSettings

    @State private var apps: [GitHubAppRecord] = []
    @State private var avatars: [GitHubAppRecord.ID: Data] = [:]
    @State private var sourceCount = 0
    @State private var touchIDAvailable = false
    @State private var passwordApprovalApplies = false
    @State private var macFilter: GrantsMacFilter = .all
    @State private var liveGrantProviderFilter: AuditProvider?
    @State private var liveGrantQuery = ""
    @State private var liveGrantsPageIndex = 0
    @State private var recentRequestsPageIndex = 0
    /// Grant detail (screen 2d) inside this window; nil shows the list.
    @State private var selectedGrantID: GrantSummary.ID?
    /// Recent-request detail; cleared when the row leaves the ring.
    @State private var selectedRequestID: RecentGateRequest.ID?
    /// 30-day History screen; remounted each open so fetchAll refreshes.
    @State private var showingHistory = false

    private var hasSources: Bool { sourceCount > 0 }
    private let policyCeilingSeconds = PolicyLoader.load(from: .main).grant.maxTTLSeconds

    private var selectedGrant: GrantSummary? {
        guard let selectedGrantID else { return nil }
        return grantsModel.grants.first { $0.id == selectedGrantID }
    }

    private var selectedRequest: RecentGateRequest? {
        guard let selectedRequestID else { return nil }
        return grantsModel.recentRequests.first { $0.id == selectedRequestID }
    }

    /// Mixed mode serves no relay Macs, whatever an earlier gate mode paired.
    private var pairedRelays: [PairedRelay] { relayClientHost == nil ? relayHost.pairedRelays : [] }

    private var hasForwardedContent: Bool {
        guard let relayClientHost else { return false }
        return !relayClientHost.waitingCalls.isEmpty || !relayClientHost.recentCalls.isEmpty
            || !relayClientHost.hostGrants.isEmpty
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            titleChrome
            statusStrip
            if let relayClientHost {
                RelayStatusStrip(
                    gateName: relayClientHost.pairedGate?.gateName,
                    reachability: relayClientHost.reachability,
                    isMixed: true
                )
                .modifier(RelayHostGrantsRefresh(relayClientHost: relayClientHost))
            }
            if let grant = selectedGrant {
                GrantDetailView(
                    grant: grant,
                    onBack: { selectedGrantID = nil },
                    onEnd: {
                        let id = grant.id
                        selectedGrantID = nil
                        grantsModel.end(id)
                    }
                )
            } else if let request = selectedRequest {
                RequestDetailView(
                    request: request,
                    pairedRelays: pairedRelays,
                    liveGrantID: request.grantID.flatMap { id in
                        grantsModel.grants.contains(where: { $0.id == id }) ? id : nil
                    },
                    onBack: { selectedRequestID = nil },
                    onOpenGrant: { grantID in
                        selectedRequestID = nil
                        selectedGrantID = grantID
                    }
                )
            } else if showingHistory {
                HistoryView(
                    store: historyStore,
                    macFilter: macFilter,
                    pairedRelays: pairedRelays,
                    liveGrantIDs: Set(grantsModel.grants.map(\.id)),
                    onBack: { showingHistory = false },
                    onOpenGrant: { grantID in
                        showingHistory = false
                        selectedGrantID = grantID
                    }
                )
            } else {
                content
                footerBar
            }
        }
        .background {
            // Fill is not an accessibility element; a frame over the buttons
            // makes XCTest isHittable false.
            Theme.Colors.surface.accessibilityHidden(true)
        }
        .frame(
            minWidth: Theme.Layout.grantsWindowMinWidth,
            minHeight: Theme.Layout.grantsWindowMinHeight
        )
        // Pull the chrome into the hidden-title-bar strip. The leading
        // trafficLightsClearance is a non-accessible gap so the system buttons
        // stay AX-hittable.
        .ignoresSafeArea(edges: .top)
        // Grant ended or expired while detail was open → back to the list.
        .onChange(of: grantsModel.grants.map(\.id)) { _, ids in
            if let selectedGrantID, !ids.contains(selectedGrantID) {
                self.selectedGrantID = nil
            }
        }
        // Request left the in-memory ring while detail was open → back to the list.
        .onChange(of: grantsModel.recentRequests.map(\.id)) { _, ids in
            if let selectedRequestID, !ids.contains(selectedRequestID) {
                self.selectedRequestID = nil
            }
        }
        // Apps / Touch ID are not Observable; re-check so Settings import shows up here.
        .task {
            while !Task.isCancelled {
                await refreshStatus()
                try? await Task.sleep(for: .seconds(2))
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: GitHubAppAvatarStore.didChange)) { _ in
            refreshAvatars()
        }
        .onChange(of: macFilter) { _, _ in
            liveGrantsPageIndex = 0
            recentRequestsPageIndex = 0
        }
        .onChange(of: pairedRelays.map(\.relayID)) { _, ids in
            if ids.isEmpty {
                macFilter = .all
            } else if case .relay(let id) = macFilter, !ids.contains(id) {
                macFilter = .all
            }
        }
        // One sheet at a time for the oldest pending request.
        // The setter is a no-op: SwiftUI may write nil when swapping items; that must not Deny.
        .sheet(
            item: Binding(
                get: { grantsModel.pendingAuthorizations.first },
                set: { _ in }
            )
        ) { item in
            let current = grantsModel.pendingAuthorizations.first { $0.id == item.id } ?? item
            AuthorizationRequestPanel(
                item: current,
                showsHeader: true,
                githubAppAvatar: approvalAvatar(for: current.request),
                biometryAvailable: touchIDAvailable,
                isVerifying: grantsModel.verifyingRequestIDs.contains(item.id),
                onAllow: { grantsModel.allow(requestID: item.id) },
                onDeny: { grantsModel.deny(requestID: item.id) }
            )
            .frame(width: Theme.Layout.approvalWindowIdealWidth)
            .interactiveDismissDisabled()
        }
    }

    // MARK: - Title chrome

    private var titleChrome: some View {
        HStack(alignment: .top, spacing: 0) {
            // Fixed height so this gap does not stretch the row down the window.
            // Not an accessibility element and not a hit target.
            Color.clear
                .frame(width: TitleChromeDragHandle.trafficLightsClearance, height: 1)
                .allowsHitTesting(false)
                .accessibilityHidden(true)
            titleChromeRow
        }
    }

    private var titleChromeRow: some View {
        HStack(spacing: Theme.Spacing.gutterSM) {
            Spacer(minLength: 0)
            // Decorative: let TitleChromeDragHandle receive drag / double-click.
            HStack(spacing: Theme.Spacing.gutterXS) {
                Image(systemName: "lock.shield")
                    .font(.system(size: Theme.Layout.titleGlyphPointSize))
                    .foregroundStyle(Theme.Colors.primary)
                Text("Gate425")
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
            }
            .allowsHitTesting(false)
            Spacer(minLength: 0)
            Button {
                openSettings()
            } label: {
                HStack(spacing: Theme.Spacing.gutterXS) {
                    Image(systemName: "slider.horizontal.3")
                        .font(.system(size: Theme.Layout.titleGlyphPointSize))
                    Text("Settings…")
                        .font(Theme.Typography.labelSM)
                }
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXS / 2)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
        .padding(.trailing, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterSM)
        // Drag handle behind the chrome, starting after the traffic lights.
        // Settings keeps its own hits. With the body's top safe-area ignore, this
        // row sits in the title strip (window y ≈ 0…chromeHeight).
        .background {
            TitleChromeDragHandle()
        }
        .background(Theme.Colors.surfaceContainerLow)
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(Theme.Colors.outlineVariant)
                .frame(height: Theme.Layout.hairline)
        }
    }

    // MARK: - Status strip

    private var statusStrip: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            GrantsStatusStripContent(
                sourceCount: sourceCount,
                pairedRelayCount: pairedRelays.count,
                touchIDAvailable: touchIDAvailable,
                passwordApprovalApplies: passwordApprovalApplies
            )
        }
    }

    // MARK: - Body

    @ViewBuilder
    private var content: some View {
        let grants = grantsModel.grants
        let pending = grantsModel.pendingAuthorizations
        let recent = grantsModel.recentRequests
        let idleReady =
            hasSources
            && grants.isEmpty
            && pending.isEmpty
            && pairedRelays.isEmpty
            && recent.isEmpty
            && !hasForwardedContent

        if !hasSources && grants.isEmpty && pending.isEmpty
            && pairedRelays.isEmpty && recent.isEmpty && !hasForwardedContent
        {
            emptyNoKey
        } else if idleReady {
            emptyReady
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterLG) {
                    if !pending.isEmpty {
                        pendingSection(pending: pending)
                    }
                    LiveGrantsSectionContent(
                        grants: grants,
                        pairedRelays: pairedRelays,
                        macFilter: $macFilter,
                        pageIndex: $liveGrantsPageIndex,
                        providerFilter: $liveGrantProviderFilter,
                        query: $liveGrantQuery,
                        apps: apps,
                        avatars: avatars,
                        onSelect: { selectedGrantID = $0 },
                        onEnd: { grantsModel.end($0) }
                    )
                    if !pairedRelays.isEmpty {
                        TimelineView(.periodic(from: .now, by: 1)) { context in
                            ConnectedRelayMacsSection(
                                relays: pairedRelays,
                                connectedRelayIDs: relayHost.connectedRelayIDs,
                                grants: grants,
                                recentRequests: recent,
                                now: context.date
                            )
                        }
                    }
                    RecentRequestsSectionContent(
                        filtered: recent.filter { macFilter.matches(host: $0.host) },
                        pairedRelays: pairedRelays,
                        pageIndex: $recentRequestsPageIndex,
                        onSelect: { selectedRequestID = $0 },
                        onOpenHistory: { showingHistory = true }
                    )
                    if let relayClientHost {
                        forwardedSection(relayClientHost)
                    }
                }
                .padding(Theme.Spacing.gutterXL)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func forwardedSection(_ host: RelayClientHost) -> some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let gateName = host.pairedGate?.gateName
            RelayRequestLists(
                gateName: gateName,
                waiting: host.waitingCalls,
                recent: host.recentCalls,
                hostGrants: host.hostGrants,
                now: context.date,
                recentTitle: String(localized: "Forwarded to \(gateName ?? String(localized: "the gate"))")
            )
        }
    }

    private func pendingSection(pending: [PendingAuthorizationSummary]) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            Text("PENDING AUTHORIZATION")
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .tracking(0.2)
            ForEach(pending) { item in
                AuthorizationRequestPanel(
                    item: item,
                    showsHeader: false,
                    githubAppAvatar: approvalAvatar(for: item.request),
                    biometryAvailable: touchIDAvailable,
                    isVerifying: grantsModel.verifyingRequestIDs.contains(item.id),
                    onAllow: { grantsModel.allow(requestID: item.id) },
                    onDeny: { grantsModel.deny(requestID: item.id) }
                )
            }
        }
    }

    // MARK: - Empty states

    private var emptyNoKey: some View {
        VStack(spacing: Theme.Spacing.gutterMD) {
            Spacer(minLength: 0)
            ZStack {
                Circle()
                    .fill(Theme.Colors.surfaceContainer)
                    .overlay(Circle().stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline))
                    .frame(width: Theme.Layout.emptyGlyphCircle, height: Theme.Layout.emptyGlyphCircle)
                Image(systemName: "key")
                    .font(.system(size: Theme.Layout.emptyGlyphPointSize))
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            VStack(spacing: Theme.Spacing.gutterXS) {
                Text("No sources configured")
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text("Add a source in Settings to start approving agent requests.")
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: Theme.Layout.emptyCopyMaxWidth)
            }
            Button {
                openSettings()
            } label: {
                Text("Open Settings…")
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.onPrimary)
                    .padding(.horizontal, Theme.Spacing.gutterMD)
                    .padding(.vertical, Theme.Spacing.gutterSM)
                    .background(Theme.Colors.primary)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
            }
            .buttonStyle(.plain)
            Spacer(minLength: 0)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(Theme.Spacing.gutterXL)
    }

    private var emptyReady: some View {
        GrantsIdleReadyContent(apps: apps, avatars: avatars)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .padding(Theme.Spacing.gutterXL)
    }

    // MARK: - Footer

    private var footerBar: some View {
        GrantsGateFooterBar(
            grants: grantsModel.grants,
            policyCeilingSeconds: policyCeilingSeconds > 0 ? policyCeilingSeconds : nil,
            onEndAll: { grantsModel.endAll() }
        )
    }

    // MARK: - Helpers

    private func refreshStatus() async {
        let currentApps = await vault.apps()
        if currentApps != apps {
            apps = currentApps
            refreshAvatars()
        }
        let otherModes = otherSourceModes()
        sourceCount = currentApps.count + otherModes.count
        touchIDAvailable = Biometry.system()
        passwordApprovalApplies = GrantsStatusStripContent.passwordApprovalApplies(
            touchIDAvailable: touchIDAvailable,
            apps: currentApps,
            allowed: PasswordApprovalSetting.load(),
            otherModes: otherModes
        )
    }

    private func approvalAvatar(for request: AuthorizationRequest) -> Data? {
        guard let appID = request.appID,
              let app = apps.first(where: { $0.appID == appID }) else { return nil }
        return avatars[app.id]
    }

    private func refreshAvatars() {
        guard !apps.isEmpty,
              let directory = try? GitHubAppAvatarStore.applicationSupportDirectory()
        else {
            avatars = [:]
            return
        }
        let store = GitHubAppAvatarStore(directory: directory)
        avatars = apps.reduce(into: [:]) { $0[$1.id] = store.load($1.id) }
    }
}

// MARK: - Status strip (renderable)

/// Status strip shared with the main-window render fixtures.
struct GrantsStatusStripContent: View {
    let sourceCount: Int
    var pairedRelayCount: Int = 0
    let touchIDAvailable: Bool
    var passwordApprovalApplies = false

    private var hasSources: Bool { sourceCount > 0 }

    /// Without Touch ID, a password source can still be approved while the owner's switch is on (D13).
    static func passwordApprovalApplies(
        touchIDAvailable: Bool,
        apps: [GitHubAppRecord],
        allowed: Bool,
        otherModes: [VaultAtRestMode] = []
    ) -> Bool {
        !touchIDAvailable && allowed && (apps.map(\.atRestMode) + otherModes).contains(.password)
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            statusRow(spacing: Theme.Spacing.gutterMD)
            statusRow(spacing: Theme.Spacing.gutterSM)
            // Narrow window: two rows (Apps+Relays / Touch ID).
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                HStack(spacing: Theme.Spacing.gutterMD) {
                    appsItem
                    if pairedRelayCount > 0 {
                        relaysItem
                    }
                    Spacer(minLength: 0)
                }
                HStack(spacing: Theme.Spacing.gutterMD) {
                    touchIDItem
                    Spacer(minLength: 0)
                }
            }
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterSM)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.Colors.surfaceContainerLow)
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(Theme.Colors.outlineVariant)
                .frame(height: Theme.Layout.hairline)
        }
    }

    private func statusRow(spacing: CGFloat) -> some View {
        HStack(spacing: spacing) {
            appsItem
            if pairedRelayCount > 0 {
                Spacer(minLength: Theme.Spacing.gutterXS)
                relaysItem
            }
            Spacer(minLength: Theme.Spacing.gutterXS)
            touchIDItem
        }
    }

    private var appsItem: some View {
        HStack(spacing: Theme.Spacing.gutterXS) {
            Image(systemName: hasSources ? "key" : "key.slash")
                .font(.system(size: Theme.Layout.statusGlyphPointSize))
                .foregroundStyle(hasSources ? Theme.Colors.onSurfaceVariant : Theme.Colors.error)
            Text(sourceCount == 1
                ? String(localized: "1 Source")
                : String(localized: "\(String(sourceCount)) Sources"))
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurface)
                .monospacedDigit()
                .lineLimit(1)
        }
        .fixedSize(horizontal: true, vertical: false)
    }

    private var relaysItem: some View {
        HStack(spacing: Theme.Spacing.gutterXS) {
            Image(systemName: "laptopcomputer")
                .font(.system(size: Theme.Layout.statusGlyphPointSize))
                .foregroundStyle(Theme.Colors.primary)
            Text(UIFormatting.relaysStatusLine(pairedCount: pairedRelayCount))
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurface)
                .monospacedDigit()
                .lineLimit(1)
        }
        .fixedSize(horizontal: true, vertical: false)
    }

    private var approvalLine: String {
        if passwordApprovalApplies { return String(localized: "Approval: Mac password") }
        return touchIDAvailable
            ? String(localized: "Touch ID: Available")
            : String(localized: "Touch ID: Not available")
    }

    private var touchIDItem: some View {
        HStack(spacing: Theme.Spacing.gutterXS) {
            Image(systemName: passwordApprovalApplies ? "lock" : "touchid")
                .font(.system(size: Theme.Layout.statusGlyphPointSize))
                .foregroundStyle(touchIDAvailable ? Theme.Colors.success : Theme.Colors.onSurfaceVariant)
            Text(approvalLine)
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurface)
                .lineLimit(1)
        }
        .fixedSize(horizontal: true, vertical: false)
    }
}

// MARK: - Idle ready body (renderable)

/// Idle main-window body when Apps exist and no live grants (/ Stitch 2c).
/// No ScrollView so ImageRenderer draws the Sealed Keys rows.
struct GrantsIdleReadyContent: View {
    let apps: [GitHubAppRecord]
    var avatars: [GitHubAppRecord.ID: Data] = [:]

    var body: some View {
        VStack(spacing: Theme.Spacing.gutterLG) {
            Spacer(minLength: 0)
            readyHeader
            sealedKeysBlock
            Spacer(minLength: 0)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var readyHeader: some View {
        VStack(spacing: Theme.Spacing.gutterXS) {
            if apps.count <= 1 {
                ZStack {
                    Circle()
                        .fill(Theme.Colors.surfaceContainer)
                        .overlay(Circle().stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline))
                        .frame(width: Theme.Layout.emptyGlyphCircle, height: Theme.Layout.emptyGlyphCircle)
                    Image(systemName: "checkmark.shield")
                        .font(.system(size: Theme.Layout.emptyGlyphPointSize))
                        .foregroundStyle(Theme.Colors.primary)
                }
            }
            Text("Ready for agent requests")
                .font(Theme.Typography.titleSM)
                .foregroundStyle(Theme.Colors.onSurface)
            Text("No live grants. An AI client will ask here when it needs a token.")
                .font(Theme.Typography.bodyMD)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .multilineTextAlignment(.center)
                .frame(maxWidth: Theme.Layout.emptyCopyMaxWidth)
        }
        .frame(maxWidth: .infinity)
    }

    @ViewBuilder
    private var sealedKeysBlock: some View {
        if apps.count == 1, let app = apps.first {
            SealedKeyRow(app: app, avatar: avatars[app.id])
                .background(Theme.Colors.card)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                        .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                )
        } else if apps.count > 1 {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                Text(UIFormatting.sealedKeysHeader(count: apps.count).uppercased())
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .tracking(Theme.Layout.settingsSectionTracking)
                VStack(spacing: 0) {
                    ForEach(Array(apps.enumerated()), id: \.element.id) { index, app in
                        if index > 0 {
                            Rectangle()
                                .fill(Theme.Colors.outlineVariant)
                                .frame(height: Theme.Layout.hairline)
                        }
                        SealedKeyRow(app: app, avatar: avatars[app.id])
                    }
                }
                .background(Theme.Colors.card)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                        .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                )
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct SealedKeyRow: View {
    let app: GitHubAppRecord
    let avatar: Data?

    var body: some View {
        HStack(spacing: Theme.Spacing.gutterMD) {
            HStack(spacing: Theme.Spacing.gutterSM) {
                if let avatar {
                    GitHubAppAvatarMark(data: avatar, side: Theme.Layout.githubAppAvatarSide)
                        .accessibilityHidden(true)
                } else {
                    Image(systemName: "key")
                        .font(.system(size: Theme.Layout.sealedKeyRowGlyphPointSize))
                        .foregroundStyle(Theme.Colors.primary)
                }
                Text(app.displayName)
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .lineLimit(1)
                Text(UIFormatting.sealedAppIDText(app.appID))
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .monospacedDigit()
                    .lineLimit(1)
            }
            Spacer(minLength: Theme.Spacing.gutterSM)
            Text("Sealed")
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSuccessContainer)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .background(Theme.Colors.successContainer)
                .clipShape(Capsule())
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterSM)
    }
}

// MARK: - Grant row

private struct GrantRow: View {
    let grant: GrantSummary
    let avatar: Data?
    let onSelect: () -> Void
    let onEnd: () -> Void

    var body: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            Button(action: onSelect) {
                HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
                    providerMark
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                        HStack(spacing: Theme.Spacing.gutterSM) {
                            providerBadge
                            Text(grant.owner)
                                .font(Theme.Typography.titleSM)
                                .foregroundStyle(Theme.Colors.onSurface)
                                .lineLimit(1)
                            Text(
                                UIFormatting.grantRowClientExpiresLine(
                                    clientProduct: grant.clientProduct,
                                    expiresAt: grant.expiresAt
                                )
                            )
                            .font(Theme.Typography.bodySM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                            .monospacedDigit()
                            .lineLimit(1)
                        }
                        Text(grant.displayScope)
                            .font(Theme.Typography.monoSM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                            .lineLimit(2)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    Image(systemName: "chevron.right")
                        .font(.system(size: Theme.Layout.grantRowChevronPointSize, weight: .regular))
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Button(action: onEnd) {
                Text("End")
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.error)
                    .padding(.horizontal, Theme.Spacing.gutterMD)
                    .padding(.vertical, Theme.Spacing.gutterXS)
                    .background(Theme.Colors.card)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                            .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                    )
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterMD)
    }

    private var providerBadge: some View {
        let isGitHub = grant.provider == .github
        return Text(UIFormatting.grantProviderBadge(grant.provider))
            .font(Theme.Typography.labelSM)
            .foregroundStyle(isGitHub ? Theme.Colors.onSecondaryContainer : Theme.Colors.onSurfaceVariant)
            .padding(.horizontal, Theme.Spacing.gutterSM)
            .padding(.vertical, Theme.Spacing.gutterXS / 2)
            .background(isGitHub ? Theme.Colors.secondaryContainer : Theme.Colors.surfaceVariant)
            .clipShape(Capsule())
    }

    @ViewBuilder
    private var providerMark: some View {
        if grant.provider == .github {
            GitHubAppAvatarMark(data: avatar, side: Theme.Layout.githubAppAvatarSide)
        } else {
            Image(systemName: providerGlyph)
                .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .frame(width: Theme.Layout.githubAppAvatarSide, height: Theme.Layout.githubAppAvatarSide)
                .background(Theme.Colors.surfaceContainer)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                .overlay {
                    RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                        .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                }
        }
    }

    private var providerGlyph: String {
        switch grant.provider {
        case .github: "key"
        case .infisical: "server.rack"
        case .kubernetes: "shippingbox"
        case .r2: "cloud"
        case .kv: "curlybraces"
        }
    }
}

extension GrantSummary {
    func avatar(in apps: [GitHubAppRecord], images: [GitHubAppRecord.ID: Data]) -> Data? {
        guard provider == .github, let appID,
              let app = apps.first(where: { $0.appID == appID })
        else { return nil }
        return images[app.id]
    }

    func matches(mac: GrantsMacFilter, provider: AuditProvider?, query: String) -> Bool {
        guard mac.matches(host: host), provider == nil || self.provider == provider else { return false }
        let query = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return true }
        let fields = [owner, clientProduct, clientName, appAlias ?? "", appID ?? "",
                      UIFormatting.grantProviderBadge(self.provider), displayScope]
        return fields.contains { $0.localizedStandardContains(query) }
    }

    fileprivate var displayScope: String {
        switch provider {
        case .infisical:
            return UIFormatting.infisicalGrantHostLoginLine(host: infisicalHost ?? "", ttlSeconds: ttlSeconds)
        case .kubernetes:
            return UIFormatting.kubernetesGrantScopeLine(
                namespace: kubernetesNamespace ?? "",
                serviceAccount: kubernetesServiceAccount ?? ""
            )
        case .r2:
            return UIFormatting.r2GrantScopeLine(ttlSeconds: ttlSeconds)
        case .kv:
            return UIFormatting.kvGrantScopeLine(ttlSeconds: ttlSeconds)
        case .github:
            return UIFormatting.scopeText(repositories: repositories, permissions: permissions)
        }
    }
}

// MARK: - Mac filter

/// Segmented All Macs / This Mac / relay names (`Radius.sm`).
struct GrantsMacFilterControl: View {
    @Binding var selection: GrantsMacFilter
    let relays: [PairedRelay]

    var body: some View {
        HStack(spacing: Theme.Spacing.gutterXS) {
            filterButton(title: String(localized: "All Macs"), value: .all)
            filterButton(title: String(localized: "This Mac"), value: .thisMac)
            ForEach(relays) { relay in
                filterButton(title: relay.name, value: .relay(relay.relayID))
            }
        }
        .padding(Theme.Spacing.gutterXXS)
        .background(Theme.Colors.surfaceContainer)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
        .accessibilityElement(children: .contain)
        .accessibilityLabel(String(localized: "Filter by Mac"))
    }

    private func filterButton(title: String, value: GrantsMacFilter) -> some View {
        let selected = selection == value
        return Button {
            selection = value
        } label: {
            Text(title)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(selected ? Theme.Colors.onSurface : Theme.Colors.onSurfaceVariant)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .background(selected ? Theme.Colors.surfaceContainerLowest : Color.clear)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                .shadow(color: selected ? Theme.Colors.outlineVariant : .clear, radius: 1, y: 1)
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Connected Relay Macs

/// Compact list of paired relay Macs with Connected / Idle pills.
struct ConnectedRelayMacsSection: View {
    let relays: [PairedRelay]
    let connectedRelayIDs: Set<UUID>
    let grants: [GrantSummary]
    let recentRequests: [RecentGateRequest]
    let now: Date

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            HStack {
                Text(
                    String(localized: "Connected Relay Macs (\(String(relays.count)))")
                        .uppercased()
                )
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .tracking(0.2)
                Spacer(minLength: 0)
                Text(String(localized: "Using this Mac as gate"))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            VStack(spacing: 0) {
                ForEach(Array(relays.enumerated()), id: \.element.id) { index, relay in
                    if index > 0 {
                        Rectangle()
                            .fill(Theme.Colors.outlineVariant)
                            .frame(height: Theme.Layout.hairline)
                    }
                    relayRow(relay)
                }
            }
            .background(Theme.Colors.surfaceContainerLow)
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                    .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
            )
        }
    }

    private func relayRow(_ relay: PairedRelay) -> some View {
        let connected = connectedRelayIDs.contains(relay.relayID)
        let activeCount = grants.filter { grant in
            guard let host = grant.host, let id = UUID(uuidString: host) else { return false }
            return id == relay.relayID
        }.count
        let lastRequest = recentRequests.first { request in
            guard let host = request.host, let id = UUID(uuidString: host) else { return false }
            return id == relay.relayID
        }?.time
        return HStack(spacing: Theme.Spacing.gutterMD) {
            HStack(spacing: Theme.Spacing.gutterSM) {
                Image(systemName: "laptopcomputer")
                    .font(.system(size: Theme.Layout.statusGlyphPointSize))
                    .foregroundStyle(connected ? Theme.Colors.primary : Theme.Colors.onSurfaceVariant)
                Text(relay.name)
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .lineLimit(1)
                Text(
                    UIFormatting.connectedRelaySubtitle(
                        activeGrantCount: activeCount,
                        lastRequestAt: lastRequest,
                        now: now
                    )
                )
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            connectedPill(connected: connected)
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterXS)
    }

    @ViewBuilder
    private func connectedPill(connected: Bool) -> some View {
        if connected {
            HStack(spacing: Theme.Spacing.gutterXS) {
                Circle()
                    .fill(Theme.Colors.success)
                    .frame(width: Theme.Layout.settingsBadgeDotSize, height: Theme.Layout.settingsBadgeDotSize)
                Text(String(localized: "Connected"))
                    .font(Theme.Typography.labelSM)
            }
            .foregroundStyle(Theme.Colors.onSuccessContainer)
            .padding(.horizontal, Theme.Spacing.gutterSM)
            .padding(.vertical, Theme.Spacing.gutterXXS)
            .background(Theme.Colors.successContainer)
            .clipShape(Capsule())
        } else {
            Text(String(localized: "Idle"))
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .background(Theme.Colors.surfaceContainer)
                .clipShape(Capsule())
                .overlay(Capsule().stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline))
        }
    }
}

// MARK: - Shared live / recent / footer sections

/// LIVE GRANTS header, Mac filter, and grant rows. Shared by the real window and ImageRenderer.
struct LiveGrantsSectionContent: View {
    let grants: [GrantSummary]
    let pairedRelays: [PairedRelay]
    @Binding var macFilter: GrantsMacFilter
    @Binding var pageIndex: Int
    @Binding var providerFilter: AuditProvider?
    @Binding var query: String
    var apps: [GitHubAppRecord] = []
    var avatars: [GitHubAppRecord.ID: Data] = [:]
    var onSelect: (GrantSummary.ID) -> Void = { _ in }
    var onEnd: (GrantSummary.ID) -> Void = { _ in }

    var body: some View {
        let filtered = grants.filter { $0.matches(mac: macFilter, provider: providerFilter, query: query) }
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
                Text("LIVE GRANTS (\(String(filtered.count)))")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .tracking(0.2)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: Theme.Spacing.gutterSM)
                if !pairedRelays.isEmpty {
                    GrantsMacFilterControl(
                        selection: $macFilter,
                        relays: pairedRelays
                    )
                }
            }

            if !grants.isEmpty || providerFilter != nil || !query.isEmpty {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: Theme.Spacing.gutterSM) {
                        providerFilters.fixedSize(horizontal: true, vertical: false)
                        Spacer(minLength: 0)
                        searchField.frame(
                            minWidth: Theme.Layout.grantsSearchMinWidth,
                            maxWidth: Theme.Layout.grantsSearchIdealWidth
                        )
                    }
                    VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                        providerFilters
                        searchField
                    }
                }
            }

            if grants.isEmpty {
                Text("No live grants")
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, Theme.Spacing.gutterSM)
            } else if filtered.isEmpty {
                SettingsGroupedCard {
                    Text("No live grants match the current filter.")
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: .infinity)
                        .padding(Theme.Spacing.gutterXL)
                }
            } else {
                PaginatedGrantRows(
                    items: filtered, pageSize: 5, sectionTitle: "Live Grants", fill: Theme.Colors.card, pageIndex: $pageIndex
                ) { grant in
                    GrantRow(
                        grant: grant,
                        avatar: grant.avatar(in: apps, images: avatars),
                        onSelect: { onSelect(grant.id) },
                        onEnd: { onEnd(grant.id) }
                    )
                }
            }
        }
        .onChange(of: providerFilter) { _, _ in pageIndex = 0 }
        .onChange(of: query) { _, _ in pageIndex = 0 }
        .onChange(of: filtered.isEmpty) { _, isEmpty in
            if isEmpty { pageIndex = 0 }
        }
    }

    private var searchField: some View {
        FilterSearchField(query: $query, prompt: String(localized: "Filter grants by source, client, or scope…"))
    }

    private var providerFilters: some View {
        let providers: [AuditProvider] = [.r2, .kv, .github, .infisical, .kubernetes]
        return HStack(spacing: Theme.Spacing.gutterXS) {
            filterButton(nil, title: String(localized: "All (\(String(grants.count)))"))
            ForEach(providers.filter { provider in
                provider == providerFilter || grants.contains { $0.provider == provider }
            }, id: \.rawValue) { provider in
                filterButton(provider, title: UIFormatting.grantProviderBadge(provider))
            }
        }
        .padding(Theme.Spacing.gutterXXS)
        .background(Theme.Colors.surfaceContainer)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        }
    }

    private func filterButton(_ provider: AuditProvider?, title: String) -> some View {
        Button {
            providerFilter = provider
        } label: {
            Text(title)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(providerFilter == provider ? Theme.Colors.onSurface : Theme.Colors.onSurfaceVariant)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .background(providerFilter == provider ? Theme.Colors.surfaceContainerLowest : Color.clear)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(providerFilter == provider ? .isSelected : [])
    }
}

/// Recent-requests header and rows. Shared by the real window and ImageRenderer.
struct RecentRequestsSectionContent: View {
    let filtered: [RecentGateRequest]
    let pairedRelays: [PairedRelay]
    @Binding var pageIndex: Int
    var onSelect: (RecentGateRequest.ID) -> Void = { _ in }
    /// Opens the 30-day History screen. Nil in ImageRenderer fixtures.
    var onOpenHistory: (() -> Void)? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            HStack {
                Text(String(localized: "Recent requests").uppercased())
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .tracking(0.2)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: 0)
                HStack(spacing: Theme.Spacing.gutterSM) {
                    Text(String(localized: "This app run only"))
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    if let onOpenHistory {
                        Button(action: onOpenHistory) {
                            Text(String(localized: "History"))
                                .font(Theme.Typography.labelSM)
                                .foregroundStyle(Theme.Colors.primary)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            if filtered.isEmpty {
                Text(String(localized: "No requests yet"))
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, Theme.Spacing.gutterSM)
            } else {
                PaginatedGrantRows(
                    items: filtered,
                    pageSize: 10,
                    sectionTitle: "Recent requests",
                    fill: Theme.Colors.surfaceContainerLow,
                    pageIndex: $pageIndex
                ) { request in
                    let label = GrantsMacFilter.hostLabel(host: request.host, pairedRelays: pairedRelays)
                    RecentRequestRowView(
                        time: request.time,
                        primaryLabel: UIFormatting.gateRecentPrimaryLine(
                            macName: UIFormatting.macHostDisplayName(label),
                            clientProduct: request.clientProduct
                        ),
                        detailLine: UIFormatting.gateRecentDetailLine(op: request.op, target: request.target),
                        outcome: request.outcome,
                        providerGlyph: providerGlyph(for: request.op),
                        onSelect: { onSelect(request.id) }
                    )
                }
            }
        }
        .onChange(of: filtered.isEmpty) { _, isEmpty in
            if isEmpty { pageIndex = 0 }
        }
    }

    private func providerGlyph(for operation: String) -> String? {
        switch operation {
        case AgentOp.githubToken: "key"
        case AgentOp.infisicalToken, AgentOp.infisicalSecrets: "server.rack"
        case AgentOp.kubernetesToken: "shippingbox"
        case AgentOp.awsCredential: "cloud"
        case AgentOp.kvEnv: "curlybraces"
        default: nil
        }
    }
}

/// Page bounds for the filtered list. A shrinking list moves an out-of-range page to the last one.
struct GrantsPage {
    let count: Int
    let index: Int
    let range: Range<Int>

    init(itemCount: Int, pageSize: Int, requestedIndex: Int) {
        count = (itemCount + pageSize - 1) / pageSize
        index = min(max(0, requestedIndex), max(0, count - 1))
        let start = index * pageSize
        range = start..<min(start + pageSize, itemCount)
    }
}

private struct PaginatedGrantRows<Item: Identifiable, Row: View>: View {
    let items: [Item]
    let pageSize: Int
    let sectionTitle: LocalizedStringKey
    let fill: Color
    @Binding var pageIndex: Int
    @ViewBuilder let row: (Item) -> Row

    var body: some View {
        let page = GrantsPage(itemCount: items.count, pageSize: pageSize, requestedIndex: pageIndex)
        VStack(spacing: Theme.Spacing.gutterXS) {
            VStack(spacing: 0) {
                ForEach(Array(items[page.range].enumerated()), id: \.element.id) { index, item in
                    if index > 0 {
                        Rectangle()
                            .fill(Theme.Colors.outlineVariant)
                            .frame(height: Theme.Layout.hairline)
                    }
                    row(item)
                }
            }
            .background(fill)
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                    .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
            )

            if page.count > 1 {
                HStack(spacing: Theme.Spacing.gutterSM) {
                    Spacer()
                    Button { pageIndex = page.index - 1 } label: {
                        Label("Previous page", systemImage: "chevron.left").labelStyle(.iconOnly)
                    }
                    .disabled(page.index == 0)
                    Text("Page \(String(page.index + 1)) of \(String(page.count))")
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .monospacedDigit()
                    Button { pageIndex = page.index + 1 } label: {
                        Label("Next page", systemImage: "chevron.right").labelStyle(.iconOnly)
                    }
                    .disabled(page.index == page.count - 1)
                }
                .buttonStyle(GrantsPageButtonStyle())
                .accessibilityElement(children: .contain)
                .accessibilityLabel(Text(sectionTitle))
            }
        }
        .onChange(of: page.index, initial: true) { _, index in pageIndex = index }
    }
}

private struct GrantsPageButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(Theme.Typography.labelSM)
            .foregroundStyle(isEnabled ? Theme.Colors.onSurface : Theme.Colors.outline)
            .frame(width: Theme.Layout.grantsPageButtonWidth, height: Theme.Layout.grantsPageButtonHeight)
            .background {
                RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                    .fill(isEnabled && !configuration.isPressed
                        ? Theme.Colors.surfaceContainerLowest
                        : Theme.Colors.surfaceContainer)
                    .strokeBorder(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
            }
            .contentShape(Rectangle())
    }
}

/// Gate footer: grant counts, version, End All. Shared by the real window and ImageRenderer.
struct GrantsGateFooterBar: View {
    let grants: [GrantSummary]
    let policyCeilingSeconds: Int?
    var onEndAll: () -> Void = {}

    var body: some View {
        let grantCount = grants.count
        let githubCount = grants.filter { $0.provider == .github }.count
        let infisicalCount = grants.filter { $0.provider == .infisical }.count
        let kubernetesCount = grants.filter { $0.provider == .kubernetes }.count
        let r2Count = grants.filter { $0.provider == .r2 }.count
        return HStack(alignment: .center, spacing: Theme.Spacing.gutterSM) {
            VStack(alignment: .leading, spacing: Theme.Layout.footerStackSpacing) {
                Text(
                    UIFormatting.activeGrantsFooterLine(
                        count: grantCount,
                        policyCeilingSeconds: policyCeilingSeconds,
                        githubCount: githubCount,
                        infisicalCount: infisicalCount,
                        kubernetesCount: kubernetesCount,
                        r2Count: r2Count
                    )
                )
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurface)
                CopyableVersionText()
            }
            Spacer(minLength: Theme.Spacing.gutterSM)
            HStack(spacing: Theme.Spacing.gutterSM) {
                Text("⌘⇧E")
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .monospacedDigit()
                Button(action: onEndAll) {
                    Text("End All")
                        .font(Theme.Typography.labelLG)
                        .foregroundStyle(Theme.Colors.onErrorContainer)
                        .padding(.horizontal, Theme.Spacing.gutterMD)
                        .padding(.vertical, Theme.Spacing.gutterXS)
                        .background(Theme.Colors.errorContainer)
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                        )
                        .opacity(grantCount == 0 ? 0.5 : 1)
                }
                .buttonStyle(.plain)
                .disabled(grantCount == 0)
                .keyboardShortcut("e", modifiers: [.command, .shift])
            }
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

// MARK: - Presentational body for ImageRenderer

/// Gate main-window body without live hosts / ScrollView (ImageRenderer fixtures).
/// Composes the same section views as ``GrantsWindowView``.
struct GrantsGateWindowContent: View {
    let apps: [GitHubAppRecord]
    let sourceCount: Int
    var avatars: [GitHubAppRecord.ID: Data] = [:]
    let pairedRelayCount: Int
    let touchIDAvailable: Bool
    let pairedRelays: [PairedRelay]
    let connectedRelayIDs: Set<UUID>
    let grants: [GrantSummary]
    let recentRequests: [RecentGateRequest]
    var macFilter: GrantsMacFilter = .all
    var liveGrantsPageIndex = 0
    var recentRequestsPageIndex = 0
    let policyCeilingSeconds: Int?
    var now: Date = Date()

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            GrantsStatusStripContent(
                sourceCount: sourceCount,
                pairedRelayCount: pairedRelayCount,
                touchIDAvailable: touchIDAvailable
            )
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterLG) {
                LiveGrantsSectionContent(
                    grants: grants,
                    pairedRelays: pairedRelays,
                    macFilter: .constant(macFilter),
                    pageIndex: .constant(liveGrantsPageIndex),
                    providerFilter: .constant(nil),
                    query: .constant(""),
                    apps: apps,
                    avatars: avatars
                )
                if !pairedRelays.isEmpty {
                    ConnectedRelayMacsSection(
                        relays: pairedRelays,
                        connectedRelayIDs: connectedRelayIDs,
                        grants: grants,
                        recentRequests: recentRequests,
                        now: now
                    )
                }
                RecentRequestsSectionContent(
                    filtered: recentRequests.filter { macFilter.matches(host: $0.host) },
                    pairedRelays: pairedRelays,
                    pageIndex: .constant(recentRequestsPageIndex),
                    onOpenHistory: {}
                )
            }
            .padding(Theme.Spacing.gutterXL)
            .frame(maxWidth: .infinity, alignment: .topLeading)
            Spacer(minLength: 0)
            GrantsGateFooterBar(
                grants: grants,
                policyCeilingSeconds: policyCeilingSeconds
            )
        }
        .background(Theme.Colors.surface)
    }
}
