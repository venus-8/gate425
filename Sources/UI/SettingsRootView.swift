import BuildInfo
import SwiftUI

/// Settings tab tags persisted so the menu bar can open a specific tab.
enum SettingsTab: String, CaseIterable {
    case sources
    case grants
    case gate
    case mcp
    case about

    static let storageKey = "settings.selectedTab"

    /// Five tabs in both modes. Remote Macs
    /// sits inside Gate when `AppMode` is `.gate`.
    static func visibleTabs(mode: AppMode) -> [SettingsTab] {
        _ = mode
        return [.sources, .grants, .gate, .mcp, .about]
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
        case mcp.rawValue:
            return mcp.rawValue
        case about.rawValue:
            return about.rawValue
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

/// Settings: Sources (GitHub / k8s / Infisical / AWS), grant TTL range,
/// Gate & Relays (Remote Macs when gate), MCP tools, About, version footer.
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
            GateModeSettingsView(
                appDelegate: appDelegate,
                includeRemoteMacs: mode == .gate
            )
                .tabItem { Label("Gate & Relays", systemImage: "lock.laptopcomputer") }
                .tag(SettingsTab.gate.rawValue)
            MCPToolsView()
                .tabItem { Label("MCP", systemImage: "wrench.and.screwdriver") }
                .tag(SettingsTab.mcp.rawValue)
            AboutSettingsView()
                .tabItem { Label("About", systemImage: "info.circle") }
                .tag(SettingsTab.about.rawValue)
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
    @Binding var minSeconds: Int
    @Binding var maxSeconds: Int
    @Binding var highRiskSeconds: Int
    @Binding var r2Seconds: Int
    let policyCeilingSeconds: Int
    let defaultSeconds: Int
    let r2PolicyCeilingSeconds: Int
    let r2DefaultSeconds: Int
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
                    highRiskRow
                    SettingsCardDivider()
                    r2MinutesRow
                }

                Text(UIFormatting.grantTTLPolicyCaption(
                    policyCeilingSeconds: policyCeilingSeconds,
                    defaultSeconds: defaultSeconds
                ))
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .monospacedDigit()
                .padding(.horizontal, Theme.Spacing.gutterXS)

                Text(String(localized: "AWS temporary credentials default to \(String(r2DefaultSeconds)) s (1…\(String(r2PolicyCeilingSeconds))). A live grant keeps the seconds shown at approval."))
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
                    Text("Agents cannot raise Settings above the bundled signed policy ceiling (\(policyCeilingSeconds) s). Any MCP request asking for a longer TTL is clamped before biometry is prompted.")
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

    private var highRiskRow: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                Text("High-risk grant duration (seconds)")
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text(String(localized: "Own timer for high-risk sources, \(String(HighRiskGrantDuration.minSeconds))…\(String(policyCeilingSeconds)) s, never longer than an ordinary grant"))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .monospacedDigit()
            }
            Spacer(minLength: Theme.Spacing.gutterMD)
            HStack(spacing: Theme.Spacing.gutterSM) {
                ttlField(value: $highRiskSeconds, accessibilityLabel: String(localized: "High-risk seconds"))
                Text("s")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterMD)
    }

    private var r2MinutesRow: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                Text("AWS credential window (seconds)")
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text("How long a temporary AWS credential stays valid after Touch ID")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            Spacer(minLength: Theme.Spacing.gutterMD)
            HStack(spacing: Theme.Spacing.gutterSM) {
                ttlField(value: $r2Seconds, accessibilityLabel: String(localized: "AWS seconds"))
                Text("s")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
        }
        .padding(.horizontal, Theme.Spacing.gutterLG)
        .padding(.vertical, Theme.Spacing.gutterMD)
    }

    /// One row: title + caption, then min/max fields in seconds.
    private var allowedLifetimeRow: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                Text("Allowed lifetime (seconds)")
                    .font(Theme.Typography.labelLG)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text("Min and max grant duration an agent may request")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            Spacer(minLength: Theme.Spacing.gutterMD)
            HStack(spacing: Theme.Spacing.gutterSM) {
                ttlField(value: $minSeconds, accessibilityLabel: String(localized: "Minimum seconds"))
                Text("to")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                ttlField(value: $maxSeconds, accessibilityLabel: String(localized: "Maximum seconds"))
                Text("s")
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
    @State private var minSeconds = GrantTTLRange.standard.minSeconds
    @State private var maxSeconds = GrantTTLRange.standard.maxSeconds
    @State private var highRiskSeconds = HighRiskGrantDuration.defaultSeconds
    @State private var r2Seconds = R2CredentialMinutes.defaultSeconds

    private let policy = PolicyLoader.load(from: .main)
    private var policyCeilingSeconds: Int { policy.grant.maxTTLSeconds }
    private var r2PolicyCeilingSeconds: Int { policy.grant.maxR2TTLSeconds }

    var body: some View {
        GrantsTTLSettingsContent(
            minSeconds: $minSeconds,
            maxSeconds: $maxSeconds,
            highRiskSeconds: $highRiskSeconds,
            r2Seconds: $r2Seconds,
            policyCeilingSeconds: policyCeilingSeconds,
            defaultSeconds: GrantTTLRange.defaultSeconds,
            r2PolicyCeilingSeconds: r2PolicyCeilingSeconds,
            r2DefaultSeconds: R2CredentialMinutes.defaultSeconds
        )
        .onChange(of: minSeconds) { _, _ in
            clampAndPersist()
        }
        .onChange(of: maxSeconds) { _, _ in
            clampAndPersist()
        }
        .onChange(of: highRiskSeconds) { _, _ in
            clampAndPersist()
        }
        .onChange(of: r2Seconds) { _, _ in
            clampAndPersist()
        }
        .onAppear {
            let range = GrantTTLRange.load(from: .standard)
            minSeconds = range.minSeconds
            maxSeconds = min(range.maxSeconds, max(policyCeilingSeconds, 1))
            highRiskSeconds = HighRiskGrantDuration.loadSeconds(from: .standard, policyCeilingSeconds: policyCeilingSeconds)
            r2Seconds = R2CredentialMinutes.loadSeconds(from: .standard, policyCeilingSeconds: r2PolicyCeilingSeconds)
            clampAndPersist()
        }
    }

    /// Same bounds the steppers enforced: min ≥ 1, max ≤ policy ceiling, min ≤ max.
    private func clampAndPersist() {
        let range = GrantTTLRange.editedInSettings(
            minSeconds: minSeconds, maxSeconds: maxSeconds, policyCeilingSeconds: policyCeilingSeconds
        )
        if minSeconds != range.minSeconds { minSeconds = range.minSeconds }
        if maxSeconds != range.maxSeconds { maxSeconds = range.maxSeconds }
        GrantTTLRange.save(range, to: .standard)
        let clampedHighRisk = HighRiskGrantDuration.storedSeconds(
            highRiskSeconds, policyCeilingSeconds: policyCeilingSeconds
        )
        if highRiskSeconds != clampedHighRisk { highRiskSeconds = clampedHighRisk }
        HighRiskGrantDuration.saveSeconds(highRiskSeconds, to: .standard, policyCeilingSeconds: policyCeilingSeconds)
        let clampedR2 = R2CredentialMinutes.storedSeconds(r2Seconds, policyCeilingSeconds: r2PolicyCeilingSeconds)
        if r2Seconds != clampedR2 { r2Seconds = clampedR2 }
        R2CredentialMinutes.saveSeconds(r2Seconds, to: .standard, policyCeilingSeconds: r2PolicyCeilingSeconds)
    }
}
