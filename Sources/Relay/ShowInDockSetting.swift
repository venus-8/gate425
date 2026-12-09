import AppKit
import Foundation

/// Whether Gate425 appears in the Dock (and Cmd-Tab). Default off: menu-bar only.
/// Off → `.accessory`; on → `.regular`. Never `LSUIElement` in Info.plist — that would block
/// bringing the Dock icon back at runtime.
enum ShowInDockSetting {
    static let defaultsKey = "app.gate425.showInDock"
    static let defaultValue = false

    static func load(from defaults: UserDefaults = .standard) -> Bool {
        guard defaults.object(forKey: defaultsKey) != nil else { return defaultValue }
        return defaults.bool(forKey: defaultsKey)
    }

    static func save(_ showInDock: Bool, to defaults: UserDefaults = .standard) {
        defaults.set(showInDock, forKey: defaultsKey)
    }

    /// Pure mapping checked by unit tests; call sites apply it via `NSApp.setActivationPolicy`.
    static func activationPolicy(showInDock: Bool) -> NSApplication.ActivationPolicy {
        showInDock ? .regular : .accessory
    }
}
