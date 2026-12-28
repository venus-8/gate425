import SwiftUI

@main
struct Gate425App: App {
    /// Owns the broker, the agent channel and `grantsModel`; starts the channel at launch.
    @NSApplicationDelegateAdaptor(Gate425AppDelegate.self) private var appDelegate
    /// Switches the main window between grants (gate, mixed) and relay content without relaunch.
    @AppStorage(AppModeSetting.defaultsKey) private var modeRaw = AppMode.gate.rawValue

    var body: some Scene {
        // Singleton window so MenuBarExtra `openWindow(id:)` re-shows it.
        Window("Gate425", id: "main") {
            Group {
                if modeRaw == AppMode.relay.rawValue {
                    RelayMainWindowView(relayClientHost: appDelegate.relayClientHost)
                } else {
                    GrantsWindowView(
                        grantsModel: appDelegate.grantsModel,
                        vault: appDelegate.vault,
                        relayHost: appDelegate.relayHost,
                        historyStore: appDelegate.historyStore,
                        otherSourceModes: {
                            appDelegate.kubernetesClusters().map(\.atRestMode)
                                + appDelegate.infisicalIdentities().map(\.atRestMode)
                                + appDelegate.r2Profiles().map(\.atRestMode)
                                + appDelegate.kvSources().map(\.atRestMode)
                        },
                        relayClientHost: modeRaw == AppMode.mixed.rawValue ? appDelegate.relayClientHost : nil
                    )
                }
            }
            .modifier(MainWindowCapture(presenter: appDelegate.mainWindowPresenter))
        }
        // Title chrome is drawn by GrantsWindowView / RelayMainWindowView (shield, Settings…).
        .windowStyle(.hiddenTitleBar)
        .defaultSize(width: 560, height: 420)
        .commands {
            CommandGroup(after: .appInfo) {
                Button("End All Grants") {
                    appDelegate.grantsModel.endAll()
                }
                .disabled(appDelegate.grantsModel.grants.isEmpty)
                .keyboardShortcut("e", modifiers: [.command, .shift])
            }
        }

        // Default `.menu`: closes after actions, hover, real shortcut glyphs.
        MenuBarExtra {
            MenuBarContent(
                grantsModel: appDelegate.grantsModel,
                mainWindowPresenter: appDelegate.mainWindowPresenter
            )
        } label: {
            MenuBarLabel(grantsModel: appDelegate.grantsModel)
        }

        Settings {
            SettingsRootView(appDelegate: appDelegate)
        }
    }
}
