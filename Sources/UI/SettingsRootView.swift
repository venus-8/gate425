import BuildInfo
import SwiftUI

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

/// The Settings window and its persisted tab selection.
struct SettingsRootView: View {
    let appDelegate: Gate425AppDelegate
    @AppStorage(SettingsTab.storageKey) private var selectedTab = SettingsTab.sources.rawValue
    @AppStorage(AppModeSetting.defaultsKey) private var modeRaw = AppMode.gate.rawValue

    private var mode: AppMode { AppMode(rawValue: modeRaw) ?? .gate }

    var body: some View {
        TabView(selection: $selectedTab) {
            ForEach(SettingsTab.visibleTabs(mode: mode), id: \.self) { tab in
                pane(for: tab)
                    .tabItem { Label(tab.title, systemImage: tab.systemImage) }
                    .tag(tab.rawValue)
            }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 0) {
                SettingsCardDivider()
                HStack {
                    Spacer()
                    CopyableVersionText()
                }
                .padding(.horizontal, Theme.Spacing.gutterXL)
                .padding(.vertical, Theme.Spacing.gutterSM)
            }
            .background(Theme.Colors.surfaceContainerLow)
        }
        .frame(
            minWidth: Theme.Layout.settingsWindowMinWidth,
            idealWidth: Theme.Layout.settingsWindowIdealWidth,
            maxWidth: Theme.Layout.settingsWindowMaxWidth,
            minHeight: Theme.Layout.settingsWindowMinHeight,
            idealHeight: Theme.Layout.settingsWindowIdealHeight,
            maxHeight: Theme.Layout.settingsWindowMaxHeight
        )
        .onAppear {
            selectedTab = SettingsTab.resolvedRawValue(selectedTab)
        }
        .onChange(of: selectedTab) { _, newValue in
            let resolved = SettingsTab.resolvedRawValue(newValue)
            if resolved != newValue {
                selectedTab = resolved
            }
        }
    }

    @ViewBuilder
    private func pane(for tab: SettingsTab) -> some View {
        switch tab {
        case .sources: SourcesSettingsView(appDelegate: appDelegate)
        case .labels: LabelsSettingsView(appDelegate: appDelegate)
        case .grants: GrantsTTLSettingsView()
        case .gate: GateModeSettingsView(appDelegate: appDelegate, includeRemoteMacs: mode == .gate)
        case .mcp: MCPToolsView()
        case .backup: BackupTabView(appDelegate: appDelegate)
        case .about: AboutSettingsView()
        }
    }
}
