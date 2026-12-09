import BuildInfo
import SwiftUI

/// Settings tab tags persisted so the menu bar can open a specific tab.
enum SettingsTab: String, CaseIterable {
    case sources
    case grants
    case iPhone
    case gate
    case mcp

    static let storageKey = "settings.selectedTab"

    /// Five tabs in both modes. Remote Macs sits inside Gate when `AppMode` is `.gate`.
    static func visibleTabs(mode: AppMode) -> [SettingsTab] {
        _ = mode
        return [.sources, .grants, .iPhone, .gate, .mcp]
    }

    /// Maps a stored raw value onto a current tab. Legacy `githubApp` / `infisical` /
    /// `kubernetes` / `r2` open Sources; `remoteMacs` opens Gate.
    static func resolvedRawValue(_ raw: String) -> String {
        switch raw {
        case "githubApp", "infisical", "kubernetes", "r2", sources.rawValue:
            return sources.rawValue
        case "remoteMacs", gate.rawValue:
            return gate.rawValue
        case grants.rawValue:
            return grants.rawValue
        case iPhone.rawValue:
            return iPhone.rawValue
        case mcp.rawValue:
            return mcp.rawValue
        default:
            return sources.rawValue
        }
    }
}

/// `BuildInfo` from the app Info.plist (`CFBundleShortVersionString`, `CFBundleVersion`, `GitRevision`).
enum AppBuildInfo {
    static func make(infoDictionary: [String: Any]?) -> BuildInfo {
        BuildInfo(
            appName: infoDictionary?["CFBundleName"] as? String ?? "Gate425",
            infoDictionary: infoDictionary,
            gitRevision: infoDictionary?["GitRevision"] as? String ?? "?"
        )
    }

    static func current(bundle: Bundle = .main) -> BuildInfo {
        make(infoDictionary: bundle.infoDictionary)
    }

    static func displayString(infoDictionary: [String: Any]?) -> String {
        make(infoDictionary: infoDictionary).displayString
    }
}

/// Settings: Sources (GitHub / k8s / Infisical / AWS), grant TTL range, iPhone pairing,
/// Gate & Relays (Remote Macs when gate), MCP tools, version footer.
struct SettingsRootView: View {
    let appDelegate: Gate425AppDelegate
    @AppStorage(SettingsTab.storageKey) private var selectedTab = SettingsTab.sources.rawValue
    @AppStorage(AppModeSetting.defaultsKey) private var modeRaw = AppMode.gate.rawValue

    private var mode: AppMode { AppMode(rawValue: modeRaw) ?? .gate }

    var body: some View {
        TabView(selection: $selectedTab) {
            SourcesSettingsView(appDelegate: appDelegate)
                .tabItem { Label("Sources", systemImage: "key") }
                .tag(SettingsTab.sources.rawValue)
            GrantsTTLSettingsView()
                .tabItem { Label("Grants", systemImage: "clock") }
                .tag(SettingsTab.grants.rawValue)
            PhoneSettingsView(phoneHost: appDelegate.phoneHost)
                .tabItem { Label("iPhone", systemImage: "iphone") }
                .tag(SettingsTab.iPhone.rawValue)
            GateModeSettingsView(
                appDelegate: appDelegate,
                includeRemoteMacs: mode == .gate
            )
                .tabItem { Label("Gate & Relays", systemImage: "lock.laptopcomputer") }
                .tag(SettingsTab.gate.rawValue)
            MCPToolsView()
                .tabItem { Label("MCP", systemImage: "wrench.and.screwdriver") }
                .tag(SettingsTab.mcp.rawValue)
        }
        .frame(
            minWidth: Theme.Layout.settingsWindowMinWidth,
            minHeight: Theme.Layout.settingsWindowMinHeight
        )
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VersionFooter(info: AppBuildInfo.current(), copiedText: String(localized: "Copied"))
        }
        .onAppear {
            selectedTab = SettingsTab.resolvedRawValue(selectedTab)
        }
        .onChange(of: selectedTab) { _, newValue in
            let resolved = SettingsTab.resolvedRawValue(newValue)
            if resolved != newValue {
                selectedTab = resolved
            }
        }
        .onChange(of: modeRaw) { _, _ in
            selectedTab = SettingsTab.resolvedRawValue(selectedTab)
        }
    }
}

// MARK: - Gate mode (relay mini / gate Mac)

/// Settings → Gate & Relays: mode picker and pairing with a remote gate. Mode changes
/// stop one host and start the other without relaunch (`Gate425AppDelegate.applyMode`). Also
/// hosts "Show in Dock" and, when `includeRemoteMacs`, the Remote Macs list.
private struct GateModeSettingsView: View {
    let appDelegate: Gate425AppDelegate
    var includeRemoteMacs: Bool = false

    @State private var modeChoice: RelayModeSettingsSection.ModeChoice = .gate
    @State private var showInDock = ShowInDockSetting.defaultValue

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            let host = appDelegate.relayClientHost
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.section) {
                    RelayModeSettingsSection(
                        mode: $modeChoice,
                        pairedGateName: host.pairedGate?.gateName,
                        gateStatus: mapStatus(host.reachability),
                        pairing: mapPairing(host.pairing),
                        onBeginPairing: { host.beginPairing() },
                        onConfirmMatch: { host.confirmPairing(matches: true) },
                        onConfirmMismatch: { host.confirmPairing(matches: false) },
                        onCancelPairing: { host.cancelPairing() },
                        onUnpair: { host.unpair() }
                    )

                    VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
                        SettingsChrome.sectionHeader(String(localized: "Menu Bar"))
                        SettingsGroupedCard {
                            Toggle(isOn: $showInDock) {
                                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                                    Text("Show in Dock")
                                        .font(Theme.Typography.labelLG)
                                        .foregroundStyle(Theme.Colors.onSurface)
                                    Text("When off, Gate425 stays in the menu bar only")
                                        .font(Theme.Typography.bodySM)
                                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                                }
                            }
                            .toggleStyle(.switch)
                            .padding(.horizontal, Theme.Spacing.gutterLG)
                            .padding(.vertical, Theme.Spacing.gutterMD)
                        }
                    }

                    if includeRemoteMacs {
                        RemoteMacsSettingsView(relayHost: appDelegate.relayHost, scrolls: false)
                    }
                }
                .padding(Theme.Spacing.gutterXL)
            }
            .background(Theme.Colors.surface)
        }
        .onAppear {
            modeChoice = mapMode(AppModeSetting.load())
            showInDock = ShowInDockSetting.load()
        }
        .onChange(of: modeChoice) { _, newValue in
            appDelegate.applyMode(mapMode(newValue))
        }
        .onChange(of: showInDock) { _, newValue in
            appDelegate.applyShowInDock(newValue)
        }
    }

    private func mapMode(_ mode: AppMode) -> RelayModeSettingsSection.ModeChoice {
        switch mode {
        case .gate: .gate
        case .relay: .relay
        }
    }

    private func mapMode(_ choice: RelayModeSettingsSection.ModeChoice) -> AppMode {
        switch choice {
        case .gate: .gate
        case .relay: .relay
        }
    }

    private func mapStatus(_ reachability: RelayClientCoordinator.Reachability)
        -> RelayModeSettingsSection.GateStatus
    {
        switch reachability {
        case .unpaired: .unpaired
        case .connecting: .connecting
        case .connected: .connected
        case .unreachable: .unreachable
        }
    }

    private func mapPairing(_ pairing: RelayClientCoordinator.PairingUIState)
        -> RelayModeSettingsSection.PairingFlow
    {
        switch pairing {
        case .idle: .idle
        case .searching: .searching
        case .code(let gateName, let code): .code(gateName: gateName, digits: code)
        case .done(let gateName): .done(gateName: gateName)
        case .failed(let message): .failed(message)
        }
    }
}

// MARK: - Grants TTL (screen 4)

/// Presentational Grants pane; bindings so render tests need no UserDefaults.
struct GrantsTTLSettingsContent: View {
    @Binding var minHours: Int
    @Binding var maxHours: Int
    @Binding var r2Minutes: Int
    let policyCeiling: Int
    let defaultHours: Int
    let r2PolicyCeiling: Int
    let r2DefaultMinutes: Int
    /// `false` for ImageRenderer snapshots (ScrollView lays out empty there).
    var scrolls: Bool = true

    var body: some View {
        Group {
            if scrolls {
                ScrollView { column }
            } else {
                column
            }
        }
        .background(Theme.Colors.surface)
    }

    private var column: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.section) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
                SettingsChrome.sectionHeader(String(localized: "Grant Lifetime"))

                SettingsGroupedCard {
                    allowedLifetimeRow
                    SettingsCardDivider()
                    r2MinutesRow
                }

                Text(UIFormatting.grantTTLPolicyCaption(
                    policyCeilingHours: policyCeiling,
                    defaultHours: defaultHours
                ))
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .monospacedDigit()
                .padding(.horizontal, Theme.Spacing.gutterXS)

                Text(String(localized: "AWS temporary credentials default to \(String(r2DefaultMinutes)) min (1…\(String(r2PolicyCeiling))). A live grant keeps the minutes shown at approval."))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .monospacedDigit()
                    .padding(.horizontal, Theme.Spacing.gutterXS)
            }

            HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                Image(systemName: "checkmark.shield")
                    .font(.system(size: Theme.Layout.settingsNoticeGlyphPointSize))
                    .foregroundStyle(Theme.Colors.primary)
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                    Text("Signed policy ceiling enforced")
                        .font(Theme.Typography.titleSM)
                        .foregroundStyle(Theme.Colors.onSurface)
                    Text("Agents cannot raise Settings above the bundled signed policy ceiling (\(policyCeiling) h). Any MCP request asking for a longer TTL is clamped before biometry is prompted.")
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(Theme.Spacing.gutterLG)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.Colors.settingsNoticeFill)
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                    .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
            )
        }
        .padding(Theme.Spacing.gutterXL)
    }

    private var r2MinutesRow: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                Text("AWS credential window (minutes)")
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text("How long a temporary AWS credential stays valid after Touch ID")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            Spacer(minLength: Theme.Spacing.gutterMD)
            HStack(spacing: Theme.Spacing.gutterSM) {
                ttlField(value: $r2Minutes, accessibilityLabel: String(localized: "AWS minutes"))
                Text("min")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterMD)
    }

    /// One row: title + caption, then narrow min/max fields and "to … h" (/ Stitch 4).
    private var allowedLifetimeRow: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                Text("Allowed lifetime (hours)")
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text("Min and max grant duration an agent may request")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            Spacer(minLength: Theme.Spacing.gutterMD)
            HStack(spacing: Theme.Spacing.gutterSM) {
                ttlField(value: $minHours, accessibilityLabel: String(localized: "Minimum hours"))
                Text("to")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                ttlField(value: $maxHours, accessibilityLabel: String(localized: "Maximum hours"))
                Text("h")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterMD)
    }

    private func ttlField(value: Binding<Int>, accessibilityLabel: String) -> some View {
        TextField("", value: value, format: .number)
            .textFieldStyle(.plain)
            .font(Theme.Typography.monoSM)
            .foregroundStyle(Theme.Colors.onSurface)
            .multilineTextAlignment(.trailing)
            .monospacedDigit()
            .frame(width: Theme.Layout.settingsTTLFieldWidth)
            .padding(.horizontal, Theme.Spacing.gutterSM)
            .padding(.vertical, Theme.Spacing.gutterXS)
            .background(Theme.Colors.surfaceContainerLow)
            .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                    .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
            )
            .labelsHidden()
            .accessibilityLabel(accessibilityLabel)
    }
}

private struct GrantsTTLSettingsView: View {
    @State private var minHours = GrantTTLRange.standard.minHours
    @State private var maxHours = GrantTTLRange.standard.maxHours
    @State private var r2Minutes = R2CredentialMinutes.defaultMinutes

    private let policy = PolicyLoader.load(from: .main)
    private var policyCeiling: Int { policy.grant.maxTTLHours }
    private var r2PolicyCeiling: Int { policy.grant.maxR2TTLMinutes }

    var body: some View {
        GrantsTTLSettingsContent(
            minHours: $minHours,
            maxHours: $maxHours,
            r2Minutes: $r2Minutes,
            policyCeiling: policyCeiling,
            defaultHours: GrantTTLRange.defaultHours,
            r2PolicyCeiling: r2PolicyCeiling,
            r2DefaultMinutes: R2CredentialMinutes.defaultMinutes
        )
        .onChange(of: minHours) { _, _ in
            clampAndPersist()
        }
        .onChange(of: maxHours) { _, _ in
            clampAndPersist()
        }
        .onChange(of: r2Minutes) { _, _ in
            clampAndPersist()
        }
        .onAppear {
            let range = GrantTTLRange.load(from: .standard)
            minHours = range.minHours
            maxHours = min(range.maxHours, max(policyCeiling, 1))
            r2Minutes = R2CredentialMinutes.load(from: .standard, policyCeiling: r2PolicyCeiling)
            clampAndPersist()
        }
    }

    /// Same bounds the steppers enforced: min ≥ 1, max ≤ policy ceiling, min ≤ max.
    private func clampAndPersist() {
        let ceiling = max(policyCeiling, 1)
        var lower = max(1, minHours)
        var upper = max(1, min(maxHours, ceiling))
        if lower > upper { lower = upper }
        if upper < lower { upper = lower }
        if minHours != lower { minHours = lower }
        if maxHours != upper { maxHours = upper }
        UserDefaults.standard.set(minHours, forKey: GrantTTLRange.minHoursKey)
        UserDefaults.standard.set(maxHours, forKey: GrantTTLRange.maxHoursKey)
        let clampedR2 = R2CredentialMinutes.stored(r2Minutes, policyCeiling: r2PolicyCeiling)
        if r2Minutes != clampedR2 { r2Minutes = clampedR2 }
        R2CredentialMinutes.save(r2Minutes, to: .standard, policyCeiling: r2PolicyCeiling)
    }
}

// MARK: - iPhone (screen 5)

/// One paired phone row for Settings / render fixtures. Per-phone reachability and last-seen
/// are not on the host (left out); only aggregate reachability exists.
struct PhoneSettingsRowModel: Identifiable, Equatable {
    var id: UUID { approverID }
    let approverID: UUID
    let deviceName: String
    let needsRepairing: Bool
}

/// Presentational iPhone pane (Stitch screen 5 look; phone path unchanged).
struct PhoneSettingsContent: View {
    let phones: [PhoneSettingsRowModel]
    let maximumPaired: Int
    let hasReachablePhone: Bool
    let pairing: PhoneApprovalCoordinator.PairingState
    let pairingNotice: String?
    let displayedCode: String?
    let now: Date
    let onPair: () -> Void
    let onRemove: (UUID) -> Void
    let onMatch: () -> Void
    let onMismatch: () -> Void
    let onCancelPairing: () -> Void
    /// `false` for ImageRenderer snapshots (ScrollView lays out empty there).
    var scrolls: Bool = true

    var body: some View {
        Group {
            if scrolls {
                ScrollView { column }
            } else {
                column
            }
        }
        .background(Theme.Colors.surface)
    }

    private var column: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.section) {
            pairingSection
            pairedSection
        }
        .padding(Theme.Spacing.gutterXL)
    }

    private var pairingSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(alignment: .center) {
                SettingsChrome.sectionHeader(
                    UIFormatting.pairedPhonesHeader(count: phones.count, maximum: maximumPaired)
                )
                Spacer(minLength: Theme.Spacing.gutterSM)
                if case .idle = pairing {
                    SettingsPrimaryButton(
                        title: String(localized: "Pair iPhone…"),
                        isEnabled: phones.count < maximumPaired,
                        action: onPair
                    )
                }
            }

            Text("On the iPhone open PassSumo → approver → pair with a Mac.")
                .font(Theme.Typography.bodyMD)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)

            if case .open(let window) = pairing {
                PairingWindowCard(
                    window: window,
                    displayedCode: displayedCode ?? window.code,
                    now: now,
                    onMatch: onMatch,
                    onMismatch: onMismatch,
                    onCancel: onCancelPairing
                )
            }

            if phones.count >= maximumPaired, case .idle = pairing {
                Text("\(maximumPaired) iPhones are paired, the maximum.")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }

            if let pairingNotice {
                Text(pairingNotice)
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
        }
    }

    private var pairedSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            if phones.isEmpty {
                SettingsGroupedCard {
                    Text("None paired yet.")
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .padding(Theme.Spacing.gutterLG)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                Text(hasReachablePhone
                     ? "At least one paired phone is reachable."
                     : "No paired phone is reachable. Open PassSumo on it.")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)

                SettingsGroupedCard {
                    ForEach(Array(phones.enumerated()), id: \.element.id) { index, phone in
                        if index > 0 { SettingsCardDivider() }
                        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
                            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                                Text(phone.deviceName)
                                    .font(Theme.Typography.titleSM)
                                    .foregroundStyle(Theme.Colors.onSurface)
                                if phone.needsRepairing {
                                    Text("Needs re-pairing.")
                                        .font(Theme.Typography.bodySM)
                                        .foregroundStyle(Theme.Colors.warning)
                                }
                            }
                            Spacer(minLength: Theme.Spacing.gutterMD)
                            SettingsOutlineButton(title: String(localized: "Unpair"), role: .destructive) {
                                onRemove(phone.approverID)
                            }
                        }
                        .padding(.horizontal, Theme.Spacing.gutterLG)
                        .padding(.vertical, Theme.Spacing.gutterMD)
                    }
                }

                Text("Maximum \(maximumPaired) paired phones. Unpairing a device immediately revokes its ability to unseal keys.")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .padding(.horizontal, Theme.Spacing.gutterXS)
            }
        }
    }
}

/// PhoneApprovalHost is not Observable (no isConnected / canOpenPairingWindow either).
/// TimelineView re-reads pairedPhones / pairing / notice / reachability each second; onCode fills local state.
private struct PhoneSettingsView: View {
    let phoneHost: PhoneApprovalHost

    @State private var pairingCode: String?

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let phones = phoneHost.pairedPhones.map {
                PhoneSettingsRowModel(
                    approverID: $0.approverID,
                    deviceName: $0.deviceName,
                    needsRepairing: $0.needsRepairing
                )
            }
            PhoneSettingsContent(
                phones: phones,
                maximumPaired: ApprovalPairing.maximumPairedApprovers,
                hasReachablePhone: phoneHost.hasReachablePhone,
                pairing: phoneHost.pairing,
                pairingNotice: phoneHost.pairingNotice,
                displayedCode: pairingCode,
                now: context.date,
                onPair: {
                    pairingCode = nil
                    phoneHost.openPairingWindow { code in
                        pairingCode = UIFormatting.formatPairingCode(code)
                    }
                },
                onRemove: { phoneHost.removePairedPhone($0) },
                onMatch: { phoneHost.confirmPairing(matches: true) },
                onMismatch: { phoneHost.confirmPairing(matches: false) },
                onCancelPairing: {
                    phoneHost.cancelPairing()
                    pairingCode = nil
                }
            )
        }
    }
}

private struct PairingWindowCard: View {
    let window: PhoneApprovalCoordinator.PairingWindowState
    let displayedCode: String?
    let now: Date
    let onMatch: () -> Void
    let onMismatch: () -> Void
    let onCancel: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("Pair New iPhone")
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                Spacer()
                Image(systemName: "lock.shield")
                    .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                    .foregroundStyle(Theme.Colors.primary)
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)
            .background(Theme.Colors.surfaceContainerLow)

            SettingsCardDivider()

            VStack(spacing: Theme.Spacing.gutterLG) {
                if let raw = displayedCode ?? window.code {
                    Text("Open PassSumo on your iPhone and confirm both devices display this exact verification code before continuing.")
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .multilineTextAlignment(.center)

                    VStack(spacing: Theme.Spacing.gutterXS) {
                        Text("Short Authentication String")
                            .font(Theme.Typography.labelSM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                            .tracking(Theme.Layout.settingsSectionTracking)
                            .textCase(.uppercase)
                        Text(UIFormatting.formatPairingCode(raw))
                            .font(Theme.Typography.displayCode)
                            .tracking(Theme.Typography.displayCodeTracking)
                            .foregroundStyle(Theme.Colors.primary)
                            .monospacedDigit()
                            .minimumScaleFactor(Theme.Typography.displayCodeMinimumScaleFactor)
                            .lineLimit(1)
                            .textSelection(.disabled)
                    }
                    .padding(.vertical, Theme.Spacing.gutterLG)
                    .padding(.horizontal, Theme.Spacing.gutterMD)
                    .frame(maxWidth: .infinity)
                    .background(Theme.Colors.surfaceContainerHigh)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                            .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                    )

                    if window.answered {
                        Text("Waiting for the iPhone…")
                            .font(Theme.Typography.bodySM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    }

                    if let comparisonDeadline = window.comparisonDeadline {
                        let seconds = max(0, Int(comparisonDeadline.timeIntervalSince(now).rounded(.up)))
                        Text("Answer within \(seconds) s.")
                            .font(Theme.Typography.bodySM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                            .monospacedDigit()
                    }
                } else {
                    Text("Waiting for iPhone…")
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.onSurface)
                    Text("In PassSumo on the iPhone, choose this Mac.")
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    let seconds = max(0, Int(window.deadline.timeIntervalSince(now).rounded(.up)))
                    Text("Open for \(seconds) s more. Tries left: \(window.remainingAttempts).")
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .monospacedDigit()
                }
            }
            .padding(Theme.Spacing.gutterXL)
            .frame(maxWidth: .infinity)

            SettingsCardDivider()

            HStack {
                SettingsOutlineButton(title: String(localized: "Cancel"), action: onCancel)
                Spacer()
                if (displayedCode ?? window.code) != nil, !window.answered {
                    SettingsOutlineButton(title: String(localized: "Doesn't match"), action: onMismatch)
                    SettingsPrimaryButton(title: String(localized: "Codes Match"), action: onMatch)
                }
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)
            .background(Theme.Colors.surfaceContainerLow)
        }
        .background(Theme.Colors.card)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }
}
