import SwiftUI

/// Settings → Gate & Relays: mode picker and pairing with a remote gate. Mode changes
/// stop one host and start the other without relaunch (`Gate425AppDelegate.applyMode`). Also
/// hosts "Show in Dock" and, when `includeRemoteMacs`, the Remote Macs list.
struct GateModeSettingsView: View {
    let appDelegate: Gate425AppDelegate
    var includeRemoteMacs: Bool = false
    var scrolls = true

    @State private var modeChoice: RelayModeSettingsSection.ModeChoice = .gate
    @State private var showInDock = ShowInDockSetting.defaultValue

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            let host = appDelegate.relayClientHost
            Group {
                if scrolls {
                    ScrollView { content(host: host) }
                } else {
                    content(host: host)
                }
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

    private func content(host: RelayClientHost) -> some View {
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
                    HStack(spacing: Theme.Spacing.gutterMD) {
                        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                            Text("Show in Dock")
                                .font(Theme.Typography.labelLG)
                                .foregroundStyle(Theme.Colors.onSurface)
                                .accessibilityHidden(true)
                            Text("When off, Gate425 stays in the menu bar only")
                                .font(Theme.Typography.bodySM)
                                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        }
                        Spacer(minLength: Theme.Spacing.gutterSM)
                        Toggle("Show in Dock", isOn: $showInDock)
                            .toggleStyle(.switch)
                            .labelsHidden()
                    }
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

    private func mapMode(_ mode: AppMode) -> RelayModeSettingsSection.ModeChoice {
        switch mode {
        case .gate: .gate
        case .relay: .relay
        case .mixed: .mixed
        }
    }

    private func mapMode(_ choice: RelayModeSettingsSection.ModeChoice) -> AppMode {
        switch choice {
        case .gate: .gate
        case .relay: .relay
        case .mixed: .mixed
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
