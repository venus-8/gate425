import SwiftUI

/// First-launch window content (#552): what token files are, and the folder they need.
struct TokenFolderPromptView: View {
    /// Runs the folder picker. The window closes itself on `.chosen`.
    let choose: () -> TokenFolderPicker.Outcome
    let later: () -> Void

    @State private var didFailToChoose = false

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
            Text("Choose a folder for token files")
                .font(Theme.Typography.headlineMD)
                .foregroundStyle(Theme.Colors.onSurface)
            paragraph(Text("AI agents can ask Gate425 for a token as a file, so it does not land in the chat."))
            paragraph(Text("Gate425 needs a folder for those files. Inside the folder you choose, it keeps them in “gate425-tokens”."))
            paragraph(Text("While Gate425 is running, it deletes token files that have expired."))
            if didFailToChoose {
                Text("Could not keep access to that folder.")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onWarningContainer)
            }
            Text("You can do this later in Settings › MCP.")
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .padding(.top, Theme.Spacing.gutterXS)
            HStack(spacing: Theme.Spacing.gutterSM) {
                Spacer(minLength: 0)
                SettingsOutlineButton(title: String(localized: "Later"), action: later)
                    .keyboardShortcut(.cancelAction)
                    .accessibilityIdentifier("tokenFolderPrompt.later")
                SettingsPrimaryButton(title: String(localized: "Choose Folder…"), systemImage: "folder") {
                    switch choose() {
                    case .cancelled: break
                    case .chosen: didFailToChoose = false
                    case .failed: didFailToChoose = true
                    }
                }
                .keyboardShortcut(.defaultAction)
                .accessibilityIdentifier("tokenFolderPrompt.choose")
            }
        }
        .padding(Theme.Spacing.gutterXL)
        .frame(width: Theme.Layout.tokenFolderPromptWidth, alignment: .leading)
        .fixedSize(horizontal: false, vertical: true)
        .background(Theme.Colors.surface)
    }

    private func paragraph(_ text: Text) -> some View {
        text
            .font(Theme.Typography.bodyMD)
            .foregroundStyle(Theme.Colors.onSurface)
            .fixedSize(horizontal: false, vertical: true)
    }
}
