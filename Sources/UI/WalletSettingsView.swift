#if !GATE425_STORE
import SwiftUI

/// Settings → Sources › Wallets: list, add/rename/remove. Phrase never shown after import.
struct WalletSettingsView: View {
    let appDelegate: Gate425AppDelegate

    @State private var wallets: [WalletRecord] = []
    @State private var statusMessage: String?
    @State private var statusIsError = false
    @State private var showAddSheet = false
    @State private var renameTarget: WalletRecord?
    @State private var removeTarget: WalletRecord?

    var body: some View {
        WalletSettingsContent(
            wallets: wallets,
            statusMessage: statusMessage,
            statusIsError: statusIsError,
            onAdd: { showAddSheet = true },
            onRename: { renameTarget = $0 },
            onRemove: { removeTarget = $0 }
        )
        .task { reload() }
        .sheet(isPresented: $showAddSheet) {
            ImportWalletSheet(appDelegate: appDelegate) { record in
                statusMessage = String(localized: "Imported \(record.alias).")
                statusIsError = false
                reload()
            }
        }
        .sheet(item: $renameTarget) { target in
            RenameAliasSheet(
                title: String(localized: "Rename test wallet"),
                fieldTitle: String(localized: "Alias"),
                placeholder: target.alias,
                touchIDNote: String(localized: "Touch ID will confirm the new name. The recovery phrase stays as it is and live grants keep running."),
                initialAlias: target.alias,
                allowsEmpty: false,
                errorSentence: { _ in String(localized: "Could not rename this test wallet.") }
            ) { alias in
                let record = try await appDelegate.renameWallet(target.id, alias: alias)
                statusMessage = String(localized: "Renamed to \(record.displayName).")
                statusIsError = false
                reload()
            }
        }
        .confirmationDialog(
            "Remove \(removeTarget?.displayName ?? String(localized: "this wallet"))?",
            isPresented: Binding(
                get: { removeTarget != nil },
                set: { if !$0 { removeTarget = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Remove", role: .destructive) {
                if let removeTarget {
                    Task { await remove(removeTarget) }
                }
            }
            Button("Cancel", role: .cancel) { removeTarget = nil }
        } message: {
            Text("Its recovery phrase is deleted from this Mac. Live grants end.")
        }
    }

    private func reload() {
        wallets = appDelegate.wallets()
    }

    private func remove(_ wallet: WalletRecord) async {
        removeTarget = nil
        do {
            try await appDelegate.removeWallet(wallet.id)
            statusMessage = String(localized: "Removed \(wallet.displayName).")
            statusIsError = false
            reload()
        } catch {
            statusMessage = String(localized: "Could not remove this test wallet.")
            statusIsError = true
        }
    }
}

struct WalletSettingsContent: View {
    let wallets: [WalletRecord]
    let statusMessage: String?
    let statusIsError: Bool
    var scrolls: Bool = true
    let onAdd: () -> Void
    let onRename: (WalletRecord) -> Void
    let onRemove: (WalletRecord) -> Void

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
            walletsSection
            if let statusMessage {
                Text(statusMessage)
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(statusIsError ? Theme.Colors.error : Theme.Colors.onSurfaceVariant)
                    .textSelection(.enabled)
            }
        }
        .padding(Theme.Spacing.gutterXL)
    }

    private var walletsSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack {
                SettingsChrome.sectionHeader(String(localized: "Test Wallets"))
                Spacer(minLength: Theme.Spacing.gutterSM)
                SettingsOutlineButton(
                    title: String(localized: "Add wallet…"),
                    systemImage: "plus",
                    action: onAdd
                )
                .help("Add a BIP-39 test wallet")
            }

            if wallets.isEmpty {
                SettingsGroupedCard {
                    Text("No test wallets yet. Add one with a 12 or 24 word English recovery phrase.")
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .padding(Theme.Spacing.gutterLG)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                SettingsGroupedCard {
                    ForEach(Array(wallets.enumerated()), id: \.element.id) { index, wallet in
                        if index > 0 { SettingsCardDivider() }
                        WalletRow(
                            wallet: wallet,
                            onRename: { onRename(wallet) },
                            onRemove: { onRemove(wallet) }
                        )
                    }
                }
            }

            Text("The recovery phrase stays in the keychain. Agents get addresses and send native coin under a Touch ID login; the phrase is never returned.")
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .padding(.horizontal, Theme.Spacing.gutterXS)
        }
    }
}

private struct WalletRow: View {
    let wallet: WalletRecord
    let onRename: () -> Void
    let onRemove: () -> Void

    var body: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                Text(wallet.displayName)
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text(wallet.address)
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .textSelection(.enabled)
            }
            Spacer(minLength: Theme.Spacing.gutterSM)
            HStack(spacing: Theme.Spacing.gutterXS) {
                SettingsOutlineButton(title: String(localized: "Rename"), action: onRename)
                SettingsOutlineButton(title: String(localized: "Remove"), role: .destructive, action: onRemove)
            }
        }
        .padding(Theme.Spacing.gutterLG)
    }
}

/// Presentational import sheet body for ImageRenderer tests. No real phrase in tests.
struct ImportWalletSheetContent: View {
    @Binding var alias: String
    @Binding var phrase: String
    let isImporting: Bool
    let errorMessage: String?
    let onCancel: () -> Void
    let onImport: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(String(localized: "Add Test Wallet"))
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                Spacer()
                Image(systemName: "lock.fill")
                    .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                    .foregroundStyle(Theme.Colors.primary)
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)

            Form {
                TextField(String(localized: "Alias"), text: $alias)
                SecureField(String(localized: "Recovery phrase (12 or 24 words)"), text: $phrase)
            }
            .formStyle(.grouped)
            .disabled(isImporting)

            Text("English BIP-39 only, 12 or 24 words, empty passphrase. The phrase is wiped from this field when the sheet closes and never returned to agents.")
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .padding(.horizontal, Theme.Spacing.gutterLG)

            if let errorMessage {
                Text(errorMessage)
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.error)
                    .padding(.horizontal, Theme.Spacing.gutterLG)
            }

            HStack {
                Spacer()
                Button(String(localized: "Cancel"), action: onCancel)
                    .disabled(isImporting)
                Button(String(localized: "Import"), action: onImport)
                    .disabled(isImporting || !canImport)
                    .keyboardShortcut(.defaultAction)
            }
            .padding(Theme.Spacing.gutterLG)
        }
        .frame(minWidth: 420)
    }

    private var canImport: Bool {
        !alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !phrase.isEmpty
    }
}

struct ImportWalletSheet: View {
    let appDelegate: Gate425AppDelegate
    let onImported: (WalletRecord) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var alias: String = ""
    @State private var phrase: String = ""
    @State private var isImporting = false
    @State private var errorMessage: String?

    var body: some View {
        ImportWalletSheetContent(
            alias: $alias,
            phrase: $phrase,
            isImporting: isImporting,
            errorMessage: errorMessage,
            onCancel: {
                phrase = ""
                dismiss()
            },
            onImport: { Task { await importWallet() } }
        )
        .onDisappear { phrase = "" }
    }

    private func importWallet() async {
        errorMessage = nil
        isImporting = true
        defer {
            isImporting = false
            phrase = ""
        }
        let words = phrase
        phrase = ""
        do {
            let record = try await appDelegate.importWallet(alias: alias, phrase: words)
            onImported(record)
            dismiss()
        } catch {
            errorMessage = String(localized: "Could not import this wallet. Use 12 or 24 English BIP-39 words and try again.")
        }
    }
}
#endif
