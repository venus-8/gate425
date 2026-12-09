import AppKit
import SwiftUI

/// Menu bar extra content (Stitch screen 1 as a native `.menu` MenuBarExtra).
struct MenuBarContent: View {
    let grantsModel: GrantsModel
    /// Raises the main window under `.accessory` the same way approval sheets do.
    let mainWindowPresenter: MainWindowPresenter
    @Environment(\.openSettings) private var openSettings
    @AppStorage(SettingsTab.storageKey) private var selectedTab = SettingsTab.sources.rawValue

    var body: some View {
        // A `.menu` extra becomes NSMenu items; a TimelineView there is not a menu element. The
        // remaining time is read when SwiftUI rebuilds the menu (on a grants change), so it can lag.
        Group {
            let grants = grantsModel.grants
            let now = Date()

            // Same AppBuildInfo.displayString as Settings / main footer; click copies.
            CopyableVersionText()
            Divider()
            if grants.isEmpty {
                Button("No live grants") {}
                    .disabled(true)
            } else {
                Section("Live Grants") {
                    ForEach(grants) { grant in
                        Button(
                            UIFormatting.menuEndGrantTitle(
                                clientName: grant.clientName,
                                owner: grant.owner,
                                remaining: UIFormatting.remainingTimeText(until: grant.expiresAt, now: now)
                            )
                        ) {
                            grantsModel.end(grant.id)
                        }
                    }
                    Button("End All") { grantsModel.endAll() }
                        .keyboardShortcut("e", modifiers: [.command, .shift])
                }
            }
            Divider()
            Button("Open Gate425") { mainWindowPresenter.show() }
            Button("Settings…") {
                NSApp.activate()
                openSettings()
            }
            .keyboardShortcut(",", modifiers: .command)
            Button("MCP Tools…") {
                selectedTab = SettingsTab.mcp.rawValue
                NSApp.activate()
                openSettings()
            }
            Divider()
            Button("Quit Gate425") { NSApp.terminate(nil) }
                .keyboardShortcut("q", modifiers: .command)
        }
    }
}

/// Menu-bar label. Approval attention is driven by `GrantsModel.onAttentionNeeded` →
/// `MainWindowPresenter`, not from this label.
/// Shield alone when idle; "Gate425 · N" only while grants are live (Stitch screen 1).
struct MenuBarLabel: View {
    let grantsModel: GrantsModel

    var body: some View {
        let count = grantsModel.grants.count
        if count == 0 {
            Image(systemName: "lock.shield")
        } else {
            Label {
                Text("Gate425 · \(count)")
            } icon: {
                Image(systemName: "lock.shield")
            }
        }
    }
}
