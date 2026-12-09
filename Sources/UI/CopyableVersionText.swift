import AppKit
import SwiftUI

/// Writes `string` to `pasteboard` as `.string`. Tests pass a private named board.
enum VersionClipboard {
    @MainActor
    static func copy(_ string: String, to pasteboard: NSPasteboard = .general) {
        pasteboard.clearContents()
        pasteboard.setString(string, forType: .string)
    }
}

/// Compact version line for the main-window footer and the menu-bar menu: click copies it and
/// the line reads "Copied" for a second. Settings keeps the package `VersionFooter`, which
/// does the same in a full-width 44 pt row that does not fit these two places.
struct CopyableVersionText: View {
    var text: String = AppBuildInfo.current().displayString
    /// Localized confirmation; version `text` stays verbatim (build metadata).
    var confirmation: String = String(localized: "Copied")
    var duration: Duration = .seconds(1)

    @State private var didCopy = false

    var body: some View {
        Button(action: copyAndConfirm) {
            // Version string is data; confirmation is already localized above.
            Text(verbatim: didCopy ? confirmation : text)
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .monospacedDigit()
                .contentTransition(.identity)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("Click to copy")
        .pointerStyle(.link)
    }

    @MainActor
    private func copyAndConfirm() {
        VersionClipboard.copy(text)
        didCopy = true
        Task {
            try? await Task.sleep(for: duration)
            didCopy = false
        }
    }
}

/// Record id for one Infisical identity, plus a button that copies `uid` as plain text.
struct IdentityUIDLine: View {
    let uid: String
    var duration: Duration = .seconds(1)

    @State private var didCopy = false

    var body: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterSM) {
            Text("UID")
                .font(Theme.Typography.labelSM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
            Text(verbatim: uid)
                .font(Theme.Typography.monoSM)
                .foregroundStyle(Theme.Colors.onSurface)
                .textSelection(.enabled)
            SettingsOutlineButton(
                title: didCopy ? String(localized: "Copied") : String(localized: "Copy"),
                systemImage: "doc.on.doc",
                action: copyUID
            )
            .help("Click to copy")
            Spacer(minLength: 0)
        }
    }

    @MainActor
    private func copyUID() {
        VersionClipboard.copy(uid)
        didCopy = true
        Task {
            try? await Task.sleep(for: duration)
            didCopy = false
        }
    }
}
