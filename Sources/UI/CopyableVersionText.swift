import AppKit
import SwiftUI

/// Writes a verbatim string to the specified pasteboard.
enum VersionClipboard {
    @discardableResult
    @MainActor
    static func copy(_ string: String, to pasteboard: NSPasteboard = .general) -> Bool {
        pasteboard.clearContents()
        return pasteboard.setString(string, forType: .string)
    }
}

/// The full version/build line in window footers and the menu-bar menu.
struct CopyableVersionText: View {
    var text: String = AppBuildInfo.current().displayString

    var body: some View {
        CopyableText(text, font: Theme.Typography.labelSM, foreground: Theme.Colors.onSurfaceVariant)
    }
}

/// The record UID with a visible prefix and a verbatim clipboard payload.
struct IdentityUIDLine: View {
    let uid: String

    var body: some View {
        CopyableText(uid, display: String(localized: "UID: \(uid)"))
    }
}
