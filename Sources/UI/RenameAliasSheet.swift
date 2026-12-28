import SwiftUI

/// One-field sheet for Rename on an Infisical identity or a Kubernetes cluster. The
/// change needs Touch ID, or the password for a password source (the alias lives in the sealed
/// blob too), so it cannot be an inline edit like a GitHub App's. `commit` receives the raw field
/// text and runs the rename; a cancelled confirmation leaves the sheet open and silent, any other
/// failure shows `errorSentence`.
struct RenameAliasSheet: View {
    let title: String
    let fieldTitle: String
    let placeholder: String
    let touchIDNote: String
    /// The rename asks for the Mac password, so the note says so instead of `touchIDNote`.
    let usesPassword: Bool
    /// Every source keeps a name; only an older record may have none until it is renamed.
    let allowsEmpty: Bool
    let errorSentence: (Error) -> String
    let commit: (String) async throws -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var alias: String
    @State private var isRenaming = false
    @State private var errorMessage: String?

    init(
        title: String,
        fieldTitle: String,
        placeholder: String,
        touchIDNote: String,
        usesPassword: Bool = false,
        initialAlias: String,
        allowsEmpty: Bool,
        errorSentence: @escaping (Error) -> String,
        commit: @escaping (String) async throws -> Void
    ) {
        self.title = title
        self.fieldTitle = fieldTitle
        self.placeholder = placeholder
        self.touchIDNote = touchIDNote
        self.usesPassword = usesPassword
        self.allowsEmpty = allowsEmpty
        self.errorSentence = errorSentence
        self.commit = commit
        _alias = State(initialValue: initialAlias)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(title)
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                Spacer()
                Image(systemName: "lock.fill")
                    .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                    .foregroundStyle(Theme.Colors.primary)
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)
            .background(Theme.Colors.surfaceContainerLow)

            SettingsCardDivider()

            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                    Text(fieldTitle)
                        .font(Theme.Typography.labelLG)
                        .foregroundStyle(Theme.Colors.onSurface)
                    TextField(placeholder, text: $alias)
                        .textFieldStyle(.plain)
                        .font(Theme.Typography.bodyMD)
                        .padding(.horizontal, Theme.Spacing.gutterMD)
                        .padding(.vertical, Theme.Spacing.gutterXS)
                        .background(Theme.Colors.surfaceContainerLow)
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                        )
                        .onSubmit { if canSubmit { Task { await run() } } }
                }

                HStack(alignment: .top, spacing: Theme.Spacing.gutterSM) {
                    Image(systemName: usesPassword ? "key.fill" : "touchid")
                        .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                        .foregroundStyle(Theme.Colors.primary)
                    Text(
                        usesPassword
                            ? String(localized: "Your Mac password will confirm the new name. Live grants keep running.")
                            : touchIDNote
                    )
                        .font(Theme.Typography.bodySM)
                        .foregroundStyle(Theme.Colors.onSurface)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(Theme.Spacing.gutterMD)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.Colors.surfaceContainer)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                        .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                )

                if let errorMessage {
                    Text(errorMessage)
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.error)
                }
            }
            .padding(Theme.Spacing.gutterLG)

            SettingsCardDivider()

            HStack {
                SettingsOutlineButton(title: String(localized: "Cancel")) { dismiss() }
                Spacer()
                SettingsPrimaryButton(
                    title: isRenaming ? String(localized: "Renaming…") : String(localized: "Rename"),
                    isEnabled: !isRenaming && canSubmit
                ) {
                    Task { await run() }
                }
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)
            .background(Theme.Colors.surfaceContainerLow)
        }
        .frame(minWidth: Theme.Layout.settingsImportSheetMinWidth)
        .background(Theme.Colors.card)
    }

    private var canSubmit: Bool {
        allowsEmpty || !alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private func run() async {
        guard !isRenaming else { return }
        isRenaming = true
        defer { isRenaming = false }
        errorMessage = nil
        do {
            try await commit(alias)
            dismiss()
        } catch VaultError.cancelled {
            // Confirmation refused: nothing changed, nothing to say.
        } catch {
            errorMessage = UIFormatting.sentence(error, usesPassword: usesPassword, otherwise: errorSentence)
        }
    }
}
