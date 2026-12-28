import SwiftUI

/// Main window when `AppMode` is relay (/ Stitch 1r). Gate chrome (key / Touch ID)
/// is hidden; approval stays on the gate Mac.
struct RelayMainWindowView: View {
    let relayClientHost: RelayClientHost
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        RelayMainWindowContent(
            gateName: relayClientHost.pairedGate?.gateName,
            reachability: relayClientHost.reachability,
            waiting: relayClientHost.waitingCalls,
            recent: relayClientHost.recentCalls,
            hostGrants: relayClientHost.hostGrants,
            onOpenSettings: { openSettings() }
        )
        .modifier(RelayHostGrantsRefresh(relayClientHost: relayClientHost))
    }
}

/// Keeps "Logins on the gate for this Mac" current while the window showing it is open.
struct RelayHostGrantsRefresh: ViewModifier {
    let relayClientHost: RelayClientHost

    func body(content: Content) -> some View {
        content
            .task(id: refreshTaskID) {
                await refreshHostGrantsLoop()
            }
            .onChange(of: relayClientHost.recentCalls.map(\.id)) { _, _ in
                Task { await relayClientHost.refreshHostGrants() }
            }
    }

    /// Re-run when the paired gate changes or connectivity flips to/from connected.
    /// Do not key on every reachability value: connecting ↔ unreachable would restart the
    /// task, call refresh → ensureSession, and cancel maintain backoff.
    private var refreshTaskID: String {
        let gate = relayClientHost.pairedGate?.relayID.uuidString ?? "none"
        let connected = relayClientHost.reachability == .connected
        return "\(gate)-\(connected)"
    }

    /// Polls host grants while the main window is open (not only visible): on appear when
    /// connected, after each answered request (via onChange), and every 60 s while connected.
    private func refreshHostGrantsLoop() async {
        await relayClientHost.refreshHostGrants()
        while !Task.isCancelled {
            try? await Task.sleep(for: .seconds(60))
            guard !Task.isCancelled else { return }
            if relayClientHost.reachability == .connected {
                await relayClientHost.refreshHostGrants()
            }
        }
    }
}

/// Presentational relay main-window body. No live hosts; ImageRenderer-friendly.
struct RelayMainWindowContent: View {
    let gateName: String?
    let reachability: RelayClientCoordinator.Reachability
    let waiting: [RelayForwardedCall]
    let recent: [RelayForwardedCall]
    let hostGrants: [RelayHostGrantRow]
    var onOpenSettings: () -> Void = {}
    /// When set (render tests only), elapsed / expiry text use this instant instead of the
    /// live `TimelineView` clock so PNGs match the Stitch frame.
    var now: Date? = nil

    private var isPaired: Bool { gateName != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            titleChrome
            RelayStatusStrip(gateName: gateName, reachability: reachability)
            content
            footerBar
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
        .ignoresSafeArea(edges: .top)
    }

    // MARK: - Title chrome (same as grants window)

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
            Button(action: onOpenSettings) {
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

    // MARK: - Body

    @ViewBuilder
    private var content: some View {
        if !isPaired {
            RelayNotPairedEmptyContent(onOpenSettings: onOpenSettings)
        } else if waiting.isEmpty && recent.isEmpty && hostGrants.isEmpty {
            RelayNoRequestsEmptyContent()
        } else if let now {
            listsBody(now: now)
        } else {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                listsBody(now: context.date)
            }
        }
    }

    private func listsBody(now: Date) -> some View {
        ScrollView {
            RelayRequestLists(
                gateName: gateName,
                waiting: waiting,
                recent: recent,
                hostGrants: hostGrants,
                now: now
            )
            .padding(Theme.Spacing.pageMargin)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - Footer

    private var footerBar: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterSM) {
            CopyableVersionText()
            Spacer(minLength: Theme.Spacing.gutterSM)
            Text(
                isPaired
                    ? String(localized: "Relay mode · Keys stay on \(gateName!)")
                    : String(localized: "Relay mode")
            )
            .font(Theme.Typography.bodySM)
            .foregroundStyle(Theme.Colors.onSurfaceVariant)
            .lineLimit(1)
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

// MARK: - Status strip and request lists (also shown by the grants window in mixed mode)

/// Paired gate name and reachability.
struct RelayStatusStrip: View {
    let gateName: String?
    let reachability: RelayClientCoordinator.Reachability
    var isMixed = false

    private var isPaired: Bool { gateName != nil }

    var body: some View {
        statusStrip
    }

    private var statusStrip: some View {
        HStack(spacing: Theme.Spacing.gutterMD) {
            HStack(spacing: Theme.Spacing.gutterXS) {
                Image(systemName: "laptopcomputer")
                    .font(.system(size: Theme.Layout.statusGlyphPointSize))
                    .foregroundStyle(isPaired ? Theme.Colors.primary : Theme.Colors.onSurfaceVariant)
                Text(UIFormatting.relayStripTitle(gateName: gateName, mixed: isMixed))
                .font(Theme.Typography.labelLG)
                .foregroundStyle(isPaired ? Theme.Colors.onSurface : Theme.Colors.onSurfaceVariant)
                .lineLimit(1)
            }
            Spacer(minLength: Theme.Spacing.gutterSM)
            reachabilityPill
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

    @ViewBuilder
    private var reachabilityPill: some View {
        let label = UIFormatting.relayReachabilityLabel(reachability)
        switch reachability {
        case .connected:
            HStack(spacing: Theme.Spacing.gutterXS) {
                Circle()
                    .fill(Theme.Colors.success)
                    .frame(width: Theme.Layout.statusDotSize, height: Theme.Layout.statusDotSize)
                Text(label)
                    .font(Theme.Typography.labelSM)
            }
            .foregroundStyle(Theme.Colors.onSuccessContainer)
            .padding(.horizontal, Theme.Spacing.gutterSM)
            .padding(.vertical, Theme.Spacing.gutterXXS)
            .background(Theme.Colors.successContainer)
            .clipShape(Capsule())
        case .connecting:
            Text(label)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .background(Theme.Colors.surfaceContainer)
                .clipShape(Capsule())
                .overlay(Capsule().stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline))
        case .unreachable:
            Text(label)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onWarningContainer)
                .padding(.horizontal, Theme.Spacing.gutterSM)
                .padding(.vertical, Theme.Spacing.gutterXXS)
                .background(Theme.Colors.warningContainer)
                .clipShape(Capsule())
        case .unpaired:
            Text(label)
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

/// Waiting calls, this Mac's logins on the gate, and finished forwarded calls.
struct RelayRequestLists: View {
    let gateName: String?
    let waiting: [RelayForwardedCall]
    let recent: [RelayForwardedCall]
    let hostGrants: [RelayHostGrantRow]
    let now: Date
    /// The mixed-mode window already has its own "Recent requests" for local ones.
    var recentTitle = String(localized: "Recent requests")

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.section) {
            if !waiting.isEmpty {
                waitingSection(now: now)
            }
            if !hostGrants.isEmpty {
                hostGrantsSection(now: now)
            }
            if !recent.isEmpty {
                recentSection
            }
        }
    }

    private func waitingSection(now: Date) -> some View {
        let name = gateName ?? String(localized: "the gate")
        return VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            Text(
                String(localized: "Waiting on \(name) (\(String(waiting.count)))")
                    .uppercased()
            )
            .font(Theme.Typography.labelSM)
            .foregroundStyle(Theme.Colors.onSurfaceVariant)
            .tracking(0.2)
            ForEach(waiting) { call in
                waitingRow(call, now: now)
            }
            Text(String(localized: "Approve or deny on \(name)."))
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
        }
    }

    private func waitingRow(_ call: RelayForwardedCall, now: Date) -> some View {
        let detail = call.summary
        return HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                HStack(spacing: Theme.Spacing.gutterSM) {
                    providerChip(call.providerLabel, emphasized: true)
                    Text(call.clientLabel)
                        .font(Theme.Typography.titleSM)
                        .foregroundStyle(Theme.Colors.onSurface)
                        .lineLimit(1)
                    Text(detail)
                        .font(Theme.Typography.monoSM)
                        .foregroundStyle(Theme.Colors.onSurface)
                        .lineLimit(1)
                }
                if let reason = call.reason {
                    HStack(spacing: Theme.Spacing.gutterXS) {
                        Text(String(localized: "Unverified"))
                            .font(Theme.Typography.labelSM)
                            .foregroundStyle(Theme.Colors.onWarningContainer)
                            .padding(.horizontal, Theme.Spacing.gutterXS)
                            .padding(.vertical, Theme.Spacing.gutterXXS)
                            .background(Theme.Colors.warningContainer)
                            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                        Text(verbatim: "\"\(reason)\"")
                            .font(Theme.Typography.bodySM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                            .lineLimit(1)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Text(UIFormatting.elapsedTimeText(since: call.startedAt, now: now))
                .font(Theme.Typography.monoSM)
                .foregroundStyle(Theme.Colors.primary)
                .monospacedDigit()
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterMD)
        .background(Theme.Colors.surfaceContainerLowest)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.primary, lineWidth: Theme.Layout.hairline)
        )
    }

    private func hostGrantsSection(now: Date) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            Text(
                String(localized: "Logins on the gate for this Mac (\(String(hostGrants.count)))")
                    .uppercased()
            )
            .font(Theme.Typography.labelSM)
            .foregroundStyle(Theme.Colors.onSurfaceVariant)
            .tracking(0.2)
            ForEach(hostGrants) { grant in
                hostGrantRow(grant, now: now)
            }
        }
    }

    private func hostGrantRow(_ grant: RelayHostGrantRow, now: Date) -> some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            HStack(spacing: Theme.Spacing.gutterSM) {
                providerChip(
                    UIFormatting.grantProviderBadge(grant.provider),
                    emphasized: false
                )
                Text(grant.callerClassLabel)
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .lineLimit(1)
                Text(grant.ownerOrIdentity)
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Text(UIFormatting.remainingTimeText(until: grant.expiresAt, now: now))
                .font(Theme.Typography.monoSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .monospacedDigit()
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterSM)
        .background(Theme.Colors.surfaceContainerLowest)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }

    private var recentSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            HStack {
                Text(recentTitle.uppercased())
                    .font(Theme.Typography.labelSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .tracking(0.2)
                Spacer(minLength: 0)
                Text(String(localized: "This app run only"))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            VStack(spacing: 0) {
                ForEach(Array(recent.enumerated()), id: \.element.id) { index, call in
                    if index > 0 {
                        Rectangle()
                            .fill(Theme.Colors.outlineVariant)
                            .frame(height: Theme.Layout.hairline)
                    }
                    RecentRequestRowView(
                        time: call.endedAt ?? call.startedAt,
                        primaryLabel: call.clientLabel,
                        detailLine: UIFormatting.relayRecentDetailLine(op: call.op, summary: call.summary),
                        outcome: call.outcome
                    )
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

    private func providerChip(_ title: String, emphasized: Bool) -> some View {
        Text(title)
            .font(Theme.Typography.labelSM)
            .foregroundStyle(emphasized ? Theme.Colors.onPrimary : Theme.Colors.onSecondaryContainer)
            .padding(.horizontal, Theme.Spacing.gutterSM)
            .padding(.vertical, Theme.Spacing.gutterXXS)
            .background(emphasized ? Theme.Colors.primary : Theme.Colors.secondaryContainer)
            .clipShape(Capsule())
    }
}

// MARK: - Empty states (renderable)

/// Not paired with a gate (/ Stitch 1r — not paired).
struct RelayNotPairedEmptyContent: View {
    var onOpenSettings: () -> Void = {}

    var body: some View {
        VStack(spacing: Theme.Spacing.gutterMD) {
            Spacer(minLength: 0)
            ZStack {
                Circle()
                    .fill(Theme.Colors.surfaceContainer)
                    .frame(width: 40, height: 40)
                    .overlay(Circle().stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline))
                Image(systemName: "link.badge.plus")
                    .font(.system(size: 20))
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            VStack(spacing: Theme.Spacing.gutterXS) {
                Text(String(localized: "Not paired with a gate"))
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text(String(localized: "Settings → \(SettingsTab.gate.title) → \(RelayModeSettingsSection.pairActionTitle)"))
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .multilineTextAlignment(.center)
            }
            Button(action: onOpenSettings) {
                Text(String(localized: "Open Settings…"))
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
}

/// Paired but nothing has been forwarded yet (/ Stitch 1r — no requests yet).
struct RelayNoRequestsEmptyContent: View {
    var body: some View {
        VStack(spacing: Theme.Spacing.gutterMD) {
            Spacer(minLength: 0)
            ZStack {
                Circle()
                    .fill(Theme.Colors.surfaceContainer)
                    .frame(width: 40, height: 40)
                    .overlay(Circle().stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline))
                Image(systemName: "arrow.left.arrow.right")
                    .font(.system(size: 20))
                    .foregroundStyle(Theme.Colors.primary)
            }
            VStack(spacing: Theme.Spacing.gutterXS) {
                Text(String(localized: "No requests yet"))
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text(
                    String(localized: "Agents on this Mac use the gate425 MCP server; their requests appear here.")
                )
                .font(Theme.Typography.bodyMD)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .multilineTextAlignment(.center)
            }
            Spacer(minLength: 0)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(Theme.Spacing.gutterXL)
    }
}
