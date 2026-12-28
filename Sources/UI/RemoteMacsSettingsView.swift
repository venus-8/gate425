import SwiftUI

/// One paired relay row for Settings / render fixtures.
struct RemoteMacSettingsRowModel: Identifiable, Equatable {
    var id: UUID { relayID }
    let relayID: UUID
    let name: String
    let pairedAt: Date
}

/// Presentational Remote Macs pane: list, empty state, Pair Mac… window (SAS numeric comparison).
struct RemoteMacsSettingsContent: View {
    let relays: [RemoteMacSettingsRowModel]
    let maximumPaired: Int
    let pairing: GateRelayCoordinator.PairingState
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

    private var pairingIsOpen: Bool {
        if case .open = pairing { return true }
        return false
    }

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
        .padding(scrolls ? Theme.Spacing.gutterXL : 0)
    }

    private var pairingSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(alignment: .center) {
                SettingsChrome.sectionHeader(String(localized: "Remote Macs"))
                Spacer(minLength: Theme.Spacing.gutterSM)
                if case .idle = pairing {
                    SettingsPrimaryButton(
                        title: String(localized: "Pair Mac…"),
                        isEnabled: relays.count < maximumPaired,
                        action: onPair
                    )
                }
            }

            Text("On the other Mac open Gate425 → Settings → \(SettingsTab.gate.title) → \(RelayModeSettingsSection.pairActionTitle)")
                .font(Theme.Typography.bodyMD)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)

            if case .open(let window) = pairing {
                MacPairingWindowCard(
                    window: window,
                    displayedCode: displayedCode ?? window.code,
                    now: now,
                    onMatch: onMatch,
                    onMismatch: onMismatch,
                    onCancel: onCancelPairing
                )
            }

            if relays.count >= maximumPaired, case .idle = pairing {
                Text("\(maximumPaired) Macs are paired, the maximum.")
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
            // Hide empty state while a pairing window is open.
            if relays.isEmpty {
                if !pairingIsOpen {
                    SettingsGroupedCard {
                        Text("No Mac uses this gate")
                            .font(Theme.Typography.bodyMD)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                            .padding(Theme.Spacing.gutterLG)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            } else {
                SettingsGroupedCard {
                    ForEach(Array(relays.enumerated()), id: \.element.id) { index, relay in
                        if index > 0 { SettingsCardDivider() }
                        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
                            Image(systemName: "desktopcomputer")
                                .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                                .foregroundStyle(Theme.Colors.primary)
                            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                                Text(relay.name)
                                    .font(Theme.Typography.titleSM)
                                    .foregroundStyle(Theme.Colors.onSurface)
                                Text(UIFormatting.remoteMacPairedDateLine(relay.pairedAt))
                                    .font(Theme.Typography.bodySM)
                                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                            }
                            Spacer(minLength: Theme.Spacing.gutterMD)
                            SettingsOutlineButton(title: String(localized: "Remove"), role: .destructive) {
                                onRemove(relay.relayID)
                            }
                        }
                        .padding(.horizontal, Theme.Spacing.gutterLG)
                        .padding(.vertical, Theme.Spacing.gutterMD)
                    }
                }

                // Align with card / section header leading edge (no gutterXS inset).
                Text("Removing a Mac deletes its trust key. Live grants for that Mac end.")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
        }
    }
}

/// Host-bound Settings pane for paired relays.
struct RemoteMacsSettingsView: View {
    let relayHost: GateRelayHost
    /// `false` when embedded under Gate & Relays so the parent ScrollView owns scrolling.
    var scrolls: Bool = true

    @State private var pairingCode: String?
    @State private var removeTarget: RemoteMacSettingsRowModel?

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let relays = relayHost.pairedRelays.map {
                RemoteMacSettingsRowModel(
                    relayID: $0.relayID,
                    name: $0.name,
                    pairedAt: $0.pairedAt
                )
            }
            RemoteMacsSettingsContent(
                relays: relays,
                maximumPaired: ApprovalPairing.maximumPairedRelays,
                pairing: relayHost.pairing,
                pairingNotice: relayHost.pairingNotice,
                displayedCode: pairingCode,
                now: context.date,
                onPair: {
                    pairingCode = nil
                    relayHost.openPairingWindow { code in
                        pairingCode = UIFormatting.formatPairingCode(code)
                    }
                },
                onRemove: { id in
                    removeTarget = relays.first { $0.relayID == id }
                },
                onMatch: { relayHost.confirmPairing(matches: true) },
                onMismatch: { relayHost.confirmPairing(matches: false) },
                onCancelPairing: {
                    relayHost.cancelPairing()
                    pairingCode = nil
                },
                scrolls: scrolls
            )
            .confirmationDialog(
                String(localized: "Remove \(removeTarget?.name ?? "this Mac")?"),
                isPresented: Binding(
                    get: { removeTarget != nil },
                    set: { if !$0 { removeTarget = nil } }
                ),
                titleVisibility: .visible
            ) {
                Button("Remove", role: .destructive) {
                    if let removeTarget {
                        relayHost.removeRelay(removeTarget.relayID)
                    }
                    self.removeTarget = nil
                }
                Button("Cancel", role: .cancel) { removeTarget = nil }
            } message: {
                Text("Its trust key is deleted. Live grants for that Mac end.")
            }
        }
    }
}

/// SAS numeric-comparison card for Mac↔Mac pairing.
private struct MacPairingWindowCard: View {
    let window: GateRelayCoordinator.PairingWindowState
    let displayedCode: String?
    let now: Date
    let onMatch: () -> Void
    let onMismatch: () -> Void
    let onCancel: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("Pair Mac")
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                Spacer()
                Image(systemName: "desktopcomputer")
                    .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                    .foregroundStyle(Theme.Colors.primary)
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)
            .background(Theme.Colors.surfaceContainerLow)

            SettingsCardDivider()

            VStack(spacing: Theme.Spacing.gutterLG) {
                if let peerName = window.peerName, !peerName.isEmpty {
                    Text("Pairing with \(peerName)")
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.onSurface)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }

                if let raw = displayedCode ?? window.code {
                    Text("Confirm both Macs display this exact verification code before continuing.")
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .multilineTextAlignment(.center)

                    VStack(spacing: Theme.Spacing.gutterXS) {
                        Text("Verification code")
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
                        Text("Waiting for the other Mac…")
                            .font(Theme.Typography.bodySM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    }

                    if let comparisonDeadline = window.comparisonDeadline {
                        let seconds = max(0, Int(comparisonDeadline.timeIntervalSince(now).rounded(.up)))
                        Text(UIFormatting.pairingAnswerWithTriesLine(
                            seconds: seconds,
                            remainingAttempts: window.remainingAttempts
                        ))
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .monospacedDigit()
                    }
                } else {
                    Text("Waiting for the other Mac…")
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.onSurface)
                    Text("On the other Mac, choose \(RelayModeSettingsSection.pairActionTitle) and select this Mac.")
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
                    SettingsOutlineButton(title: String(localized: "Doesn't Match"), action: onMismatch)
                    SettingsPrimaryButton(title: String(localized: "Match"), action: onMatch)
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
