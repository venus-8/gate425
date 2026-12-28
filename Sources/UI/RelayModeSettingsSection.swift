import SwiftUI

/// Settings section for gate, relay or mixed mode and pairing with a gate.
///
/// Presentational: bindings and closures only. Wired from `GateModeSettingsView` in Settings.
struct RelayModeSettingsSection: View {
    static var pairActionTitle: String { String(localized: "Pair with gate…") }

    enum ModeChoice: String, CaseIterable, Identifiable {
        case gate
        case relay
        case mixed

        var id: String { rawValue }

        var caption: String {
            switch self {
            case .gate: String(localized: "This Mac holds sources and handles requests from agents and paired Macs.")
            case .relay: String(localized: "This Mac forwards agent requests to the paired gate Mac.")
            case .mixed: String(localized: "Requests naming local sources are handled here; remote-only requests go to the paired gate. Requests mixing local and remote sources are refused.")
            }
        }

        var title: String {
            switch self {
            case .gate: String(localized: "This Mac holds keys")
            case .relay: String(localized: "Use gate on another Mac")
            case .mixed: String(localized: "Use gate on another Mac, plus sources on this Mac")
            }
        }
    }

    enum GateStatus: Equatable {
        case unpaired
        case connecting
        case connected
        case unreachable
    }

    enum PairingFlow: Equatable {
        case idle
        case searching
        case code(gateName: String, digits: String)
        case done(gateName: String)
        case failed(String)
    }

    @Binding var mode: ModeChoice
    var pairedGateName: String?
    var gateStatus: GateStatus
    var pairing: PairingFlow
    var onBeginPairing: () -> Void
    var onConfirmMatch: () -> Void
    var onConfirmMismatch: () -> Void
    var onCancelPairing: () -> Void
    var onUnpair: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            SettingsChrome.sectionHeader(String(localized: "Gate"))

            SettingsGroupedCard {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                    Picker(selection: $mode) {
                        ForEach(ModeChoice.allCases) { choice in
                            Text(choice.title).tag(choice)
                        }
                    } label: {
                        Text(String(localized: "Mode"))
                            .font(Theme.Typography.bodyMD)
                            .foregroundStyle(Theme.Colors.onSurface)
                    }
                    .pickerStyle(.radioGroup)
                    .padding(.horizontal, Theme.Spacing.gutterLG)
                    .padding(.vertical, Theme.Spacing.gutterMD)
                }
            }

            SettingsChrome.sectionCaption(mode.caption)

            if mode != .gate {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
                    SettingsChrome.sectionHeader(String(localized: "Paired Gate"))
                    SettingsGroupedCard { relayBody }
                }
            }
        }
    }

    @ViewBuilder
    private var relayBody: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
            if let name = pairedGateName, pairing == .idle || isTerminal(pairing) {
                HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
                    VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                        Text(name)
                            .font(Theme.Typography.titleSM)
                            .foregroundStyle(Theme.Colors.onSurface)
                        Text(statusText)
                            .font(Theme.Typography.bodySM)
                            .foregroundStyle(statusColor)
                        Text(mode == .mixed
                             ? String(localized: "Remote-only requests go to this gate; local sources are handled on this Mac.")
                             : String(localized: "Agent requests are forwarded to this gate."))
                            .font(Theme.Typography.bodySM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    }
                    Spacer(minLength: Theme.Spacing.gutterMD)
                    SettingsOutlineButton(title: String(localized: "Remove"), role: .destructive, action: onUnpair)
                }
                .padding(.horizontal, Theme.Spacing.gutterLG)
                .padding(.vertical, Theme.Spacing.gutterMD)
            }

            pairingFlowBody
        }
    }

    @ViewBuilder
    private var pairingFlowBody: some View {
        switch pairing {
        case .idle:
            if pairedGateName == nil {
                HStack {
                    Spacer(minLength: 0)
                    SettingsPrimaryButton(
                        title: Self.pairActionTitle,
                        action: onBeginPairing
                    )
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, Theme.Spacing.gutterLG)
                .padding(.vertical, Theme.Spacing.gutterMD)
            }
        case .searching:
            HStack(spacing: Theme.Spacing.gutterSM) {
                ProgressView()
                    .controlSize(.small)
                Text(String(localized: "Searching for a gate…"))
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                Spacer()
                SettingsOutlineButton(title: String(localized: "Cancel"), action: onCancelPairing)
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)
        case .code(let gateName, let digits):
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                Text(gateName)
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text(UIFormatting.formatPairingCode(digits))
                    .font(Theme.Typography.displayCode)
                    .tracking(Theme.Typography.displayCodeTracking)
                    .foregroundStyle(Theme.Colors.onSurface)
                    .lineLimit(1)
                    .minimumScaleFactor(Theme.Typography.displayCodeMinimumScaleFactor)
                Text(String(localized: "Confirm the same code is shown on the gate Mac."))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                HStack(spacing: Theme.Spacing.gutterSM) {
                    SettingsPrimaryButton(title: String(localized: "Match"), action: onConfirmMatch)
                    SettingsOutlineButton(title: String(localized: "Doesn't Match"), role: .destructive, action: onConfirmMismatch)
                    Spacer()
                    SettingsOutlineButton(title: String(localized: "Cancel"), action: onCancelPairing)
                }
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)
        case .done(let gateName):
            Text(String(localized: "Paired with \(gateName)."))
                .font(Theme.Typography.bodyMD)
                .foregroundStyle(Theme.Colors.success)
                .padding(.horizontal, Theme.Spacing.gutterLG)
                .padding(.vertical, Theme.Spacing.gutterMD)
        case .failed(let message):
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
                Text(message)
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(Theme.Colors.error)
                SettingsPrimaryButton(title: Self.pairActionTitle, action: onBeginPairing)
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)
        }
    }

    private var statusText: String {
        switch gateStatus {
        case .unpaired: String(localized: "Not paired")
        case .connecting: String(localized: "Connecting…")
        case .connected: String(localized: "Connected")
        case .unreachable: String(localized: "Unreachable")
        }
    }

    private var statusColor: Color {
        switch gateStatus {
        case .connected: Theme.Colors.success
        case .connecting: Theme.Colors.primary
        case .unreachable: Theme.Colors.warning
        case .unpaired: Theme.Colors.onSurfaceVariant
        }
    }

    private func isTerminal(_ flow: PairingFlow) -> Bool {
        switch flow {
        case .done, .failed: true
        default: false
        }
    }
}
