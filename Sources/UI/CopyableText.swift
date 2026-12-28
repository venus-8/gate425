import AppKit
import SwiftUI

/// A text button for copying an exact identifier, independent of how it is displayed.
struct CopyableText: View {
    private let text: String
    private let display: String
    private let font: Font
    private let foreground: Color
    private let help: LocalizedStringKey
    private let accessibilityID: String?
    private let pasteboard: NSPasteboard
    @State private var copyID: UUID?

    init(
        _ text: String,
        display: String? = nil,
        font: Font = Theme.Typography.monoSM,
        foreground: Color = Theme.Colors.onSurface,
        help: LocalizedStringKey = LocalizedStringKey("Click to copy"),
        accessibilityID: String? = nil,
        pasteboard: NSPasteboard = .general
    ) {
        self.text = text
        self.display = display ?? text
        self.font = font
        self.foreground = foreground
        self.help = help
        self.accessibilityID = accessibilityID
        self.pasteboard = pasteboard
    }

    var body: some View {
        if let accessibilityID {
            copyButton.accessibilityIdentifier(accessibilityID)
        } else {
            copyButton
        }
    }

    private var copyButton: some View {
        let didCopy = copyID != nil
        return Button(didCopy ? String(localized: "Copied") : display) {
            guard VersionClipboard.copy(text, to: pasteboard) else { return }
            copyID = UUID()
            AccessibilityNotification.Announcement(String(localized: "Copied")).post()
        }
        .buttonStyle(CopyableTextButtonStyle(
            display: display, font: font, foreground: foreground, didCopy: didCopy
        ))
        .help(help)
        .accessibilityLabel(Text(verbatim: display))
        .accessibilityValue(didCopy ? Text("Copied") : Text(verbatim: ""))
        .pointerStyle(.link)
        .task(id: copyID) {
            guard let copyID else { return }
            do {
                try await Task.sleep(for: Theme.Motion.copyConfirmation)
            } catch {
                return
            }
            if self.copyID == copyID {
                self.copyID = nil
            }
        }
        .onDisappear { copyID = nil }
    }
}

private struct CopyableTextButtonStyle: ButtonStyle {
    let display: String
    let font: Font
    let foreground: Color
    let didCopy: Bool

    func makeBody(configuration: Configuration) -> some View {
        // Keep a Text label for the native menu while reserving both sizes in SwiftUI rows.
        ZStack(alignment: .leading) {
            Group {
                Text(verbatim: display)
                Text("Copied")
            }
            .hidden()
            .accessibilityHidden(true)
            configuration.label
        }
        .font(font)
        .monospacedDigit()
        .foregroundStyle(didCopy ? Theme.Colors.onSuccessContainer : foreground)
        .padding(.vertical, Theme.Spacing.gutterXXS)
        .background {
            if didCopy {
                RoundedRectangle(cornerRadius: Theme.Radius.sm)
                    .fill(Theme.Colors.successContainer)
                    .padding(.horizontal, -Theme.Spacing.gutterXS)
            }
        }
        .contentShape(Rectangle())
    }
}
