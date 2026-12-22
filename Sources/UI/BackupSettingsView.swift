import AppKit
import SwiftUI

/// Settings → Sources header: the two ways keys leave and come back, both owner-made.
struct BackupSettingsButtons: View {
    /// Why export and restore are off on this Mac; `nil` when they work.
    let unavailableReason: String?
    let onExport: () -> Void
    let onRestore: () -> Void

    var body: some View {
        HStack(spacing: Theme.Spacing.gutterXS) {
            SettingsOutlineButton(title: String(localized: "Export backup…"), action: onExport)
            SettingsOutlineButton(title: String(localized: "Restore from backup…"), action: onRestore)
        }
        .disabled(unavailableReason != nil)
        .opacity(unavailableReason == nil ? 1 : 0.5)
        .help(unavailableReason ?? String(localized: "Every source key in one encrypted file, opened only with a recovery key shown at export."))
    }

    static var relayClientReason: String {
        String(localized: "This Mac is a relay client and holds no keys. Export and restore on the gate Mac.")
    }
}

/// The file the owner picked for a restore.
struct BackupRestoreSelection: Identifiable {
    let id = UUID()
    let fileName: String
    let data: Data
}

@MainActor
enum BackupPanels {
    /// `nil` when cancelled. Writes only the ciphertext.
    static func save(_ file: Data) throws -> URL? {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [BackupFile.contentType]
        panel.nameFieldStringValue = BackupFile.defaultName(on: Date())
        panel.canCreateDirectories = true
        panel.message = String(localized: "Save the encrypted backup")
        useTestDirectory(panel)
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        try BackupFile.write(file, to: url)
        return url
    }

    static func open() throws -> BackupRestoreSelection? {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [BackupFile.contentType]
        panel.message = String(localized: "Choose a Gate425 backup")
        useTestDirectory(panel)
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        return BackupRestoreSelection(fileName: url.lastPathComponent, data: try BackupFile.read(from: url))
    }

    /// A UI test starts both panels in its own empty directory.
    private static func useTestDirectory(_ panel: NSSavePanel) {
#if DEBUG
        if UITestStub.isActive { panel.directoryURL = UITestStub.backupDirectory }
#endif
    }
}

struct ExportBackupSheet: View {
    let service: BackupService
    @Environment(\.dismiss) private var dismiss
    @State private var export: BackupExport?
    @State private var errorMessage: String?
    @State private var saveError: String?
    @State private var savedPath: String?
    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
            Text("Export Backup")
                .font(Theme.Typography.titleSM)
                .foregroundStyle(Theme.Colors.onSurface)
            if let export {
                recoveryKey(export)
            } else if let errorMessage {
                BackupNote(text: errorMessage, isError: true)
            } else {
                ProgressView("Waiting for Touch ID…")
            }
            HStack {
                if savedPath == nil {
                    Button(export == nil ? String(localized: "Close") : String(localized: "Discard")) { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
                Spacer()
                if let export {
                    if savedPath == nil {
                        SettingsPrimaryButton(title: String(localized: "Save backup file…")) { save(export.file) }
                    } else {
                        SettingsPrimaryButton(title: String(localized: "Done")) { dismiss() }
                    }
                }
            }
        }
        .padding(Theme.Spacing.gutterLG)
        .frame(width: 520)
        .interactiveDismissDisabled(export != nil)
        .task {
            guard export == nil, errorMessage == nil else { return }
            do {
                export = try await service.export()
            } catch {
                errorMessage = BackupFormatting.exportError(error)
            }
        }
        .onDisappear { export = nil }
    }

    @ViewBuilder
    private func recoveryKey(_ export: BackupExport) -> some View {
        SettingsChrome.sectionHeader(String(localized: "Recovery key"))
        Text(verbatim: export.recoveryKey)
            .font(Theme.Typography.monoSM)
            .foregroundStyle(Theme.Colors.onSurface)
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityIdentifier("backup-recovery-key")
        HStack(spacing: Theme.Spacing.gutterSM) {
            SettingsOutlineButton(title: String(localized: "Copy")) {
                RecoveryKeyPasteboard.copy(export.recoveryKey)
                copied = true
            }
            if copied {
                BackupNote(text: String(localized: "Copied. The clipboard is cleared in 60 s."))
            }
        }
        BackupNote(text: String(localized: "Shown only now; Gate425 does not keep it. Keep it apart from the backup file, for example in your password manager. Without it the backup cannot be opened; with both, anyone has every key."))
        BackupList(
            title: String(localized: "In this backup (\(String(export.included.count)))"),
            lines: export.included.map { BackupFormatting.line($0) }
        )
        if !export.omitted.isEmpty {
            BackupList(
                title: String(localized: "Not in this backup"),
                lines: export.omitted.map { BackupFormatting.line($0.item, BackupFormatting.omission($0.reason)) },
                isError: true
            )
        }
        if let savedPath {
            BackupNote(text: String(localized: "Saved to \(savedPath)"))
                .accessibilityIdentifier("backup-saved-path")
        }
        if let saveError {
            BackupNote(text: saveError, isError: true)
        }
    }

    private func save(_ file: Data) {
        saveError = nil
        do {
            savedPath = try BackupPanels.save(file)?.path
        } catch {
            saveError = String(localized: "Could not write the file: \(error.localizedDescription)")
        }
    }
}

struct RestoreBackupSheet: View {
    let service: BackupService
    let selection: BackupRestoreSelection
    let onRestored: () async -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var keyText = ""
    @State private var contents: BackupContents?
    @State private var rows: [BackupPreviewRow] = []
    @State private var report: BackupRestoreReport?
    @State private var errorMessage: String?
    @State private var busy = false

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
            Text("Restore from Backup")
                .font(Theme.Typography.titleSM)
                .foregroundStyle(Theme.Colors.onSurface)
            BackupNote(text: selection.fileName)
            if let report {
                results(report)
            } else if let contents {
                preview(contents)
            } else {
                SecureField("Recovery key", text: $keyText)
                    .textFieldStyle(.roundedBorder)
                    .font(Theme.Typography.monoSM)
                    .accessibilityIdentifier("backup-restore-key")
                    .onSubmit { open() }
            }
            if let errorMessage {
                BackupNote(text: errorMessage, isError: true)
                    .accessibilityIdentifier("backup-restore-error")
            }
            HStack {
                if report == nil {
                    Button("Cancel") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                        .disabled(busy)
                }
                Spacer()
                if report != nil {
                    SettingsPrimaryButton(title: String(localized: "Done")) { dismiss() }
                } else if let contents {
                    SettingsPrimaryButton(
                        title: String(localized: "Restore"),
                        isEnabled: !busy && rows.contains { BackupFormatting.writes($0.plan) }
                    ) { restore(contents) }
                } else {
                    SettingsPrimaryButton(title: String(localized: "Open"), isEnabled: !keyText.isEmpty) { open() }
                }
            }
        }
        .padding(Theme.Spacing.gutterLG)
        .frame(width: 520)
        .interactiveDismissDisabled(busy)
        .onDisappear {
            keyText = ""
            contents?.wipe()
            contents = nil
        }
    }

    @ViewBuilder
    private func preview(_ contents: BackupContents) -> some View {
        BackupNote(text: String(localized: "Made \(contents.createdAt.formatted(date: .abbreviated, time: .shortened)). Nothing already on this Mac is overwritten."))
        BackupList(
            title: String(localized: "In this file (\(String(rows.count)))"),
            lines: rows.map { BackupFormatting.line($0.item, BackupFormatting.plan($0.plan)) }
        )
    }

    @ViewBuilder
    private func results(_ report: BackupRestoreReport) -> some View {
        BackupList(
            title: String(localized: "Restored (\(String(report.restored.count)))"),
            lines: report.restored.map { BackupFormatting.line($0) }
        )
        if !report.skipped.isEmpty {
            BackupList(
                title: String(localized: "Skipped"),
                lines: report.skipped.map { BackupFormatting.line($0.item, BackupFormatting.skip($0.reason)) }
            )
        }
        if let failure = report.failure {
            BackupList(
                title: String(localized: "Failed"),
                lines: [BackupFormatting.line(failure.item, BackupFormatting.writeError(failure.error))],
                isError: true
            )
        }
        if !report.notAttempted.isEmpty || !report.groupsNotAttempted.isEmpty {
            BackupList(
                title: String(localized: "Not restored"),
                lines: report.notAttempted.map { BackupFormatting.line($0) }
                    + report.groupsNotAttempted.map { BackupFormatting.labelLine($0) },
                isError: true
            )
        }
        if !report.restoredGroups.isEmpty || !report.skippedGroups.isEmpty {
            BackupList(
                title: String(localized: "Source labels"),
                lines: report.restoredGroups.map { BackupFormatting.labelLine($0) }
                    + report.skippedGroups.map { BackupFormatting.skippedGroup($0) }
            )
        }
    }

    private func open() {
        guard !keyText.isEmpty else { return }
        errorMessage = nil
        do {
            let opened = try service.open(file: selection.data, recoveryKey: keyText)
            keyText = ""
            Task {
                rows = await service.preview(opened)
                contents = opened
            }
        } catch {
            errorMessage = BackupFormatting.openError(error)
        }
    }

    private func restore(_ contents: BackupContents) {
        errorMessage = nil
        busy = true
        Task {
            defer { busy = false }
            do {
                report = try await service.restore(contents)
                contents.wipe()
                self.contents = nil
                await onRestored()
            } catch {
                errorMessage = BackupFormatting.restoreError(error)
            }
        }
    }
}

private struct BackupNote: View {
    let text: String
    var isError = false

    var body: some View {
        Text(verbatim: text)
            .font(Theme.Typography.bodySM)
            .foregroundStyle(isError ? Theme.Colors.error : Theme.Colors.onSurfaceVariant)
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// A titled list of names, scrolling past a handful.
private struct BackupList: View {
    let title: String
    let lines: [String]
    var isError = false
    private static let visibleLines = 8

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            SettingsChrome.sectionHeader(title)
            if lines.count > Self.visibleLines {
                ScrollView { rows }
                    .frame(height: 160)
            } else {
                rows
            }
        }
    }

    private var rows: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
            ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                BackupNote(text: line, isError: isError)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// The sentences of the backup sheets.
enum BackupFormatting {
    static func line(_ item: BackupItem, _ detail: String? = nil) -> String {
        let name = "\(item.kind.label) · \(item.name)"
        guard let detail else { return name }
        return "\(name): \(detail)"
    }

    static func labelLine(_ label: String) -> String {
        String(localized: "Label \(label)")
    }

    static func writes(_ plan: BackupPlan) -> Bool {
        if case .skip = plan { return false }
        return true
    }

    static func plan(_ plan: BackupPlan) -> String {
        switch plan {
        case .add: String(localized: "will be restored")
        case .restoreKey: String(localized: "listed here without its key, the key will be restored")
        case .relist: String(localized: "a keychain item is already here, listed again if it matches")
        case .skip(let reason): skip(reason)
        }
    }

    static func skip(_ reason: BackupSkipReason) -> String {
        switch reason {
        case .alreadyHere:
            String(localized: "skipped, already on this Mac (if it no longer opens, remove it and restore again)")
        case .nameTaken:
            String(localized: "skipped, another source here uses this name")
        case .otherKeyInKeychain:
            String(localized: "skipped, the keychain holds a different item for it, left as it is")
        case .unreadableKey:
            String(localized: "skipped, its keychain item cannot be read, left as it is")
        }
    }

    static func omission(_ reason: BackupOmission.Reason) -> String {
        switch reason {
        case .noKey: String(localized: "no key stored on this Mac")
        case .damaged: String(localized: "the stored key is damaged")
        }
    }

    static func skippedGroup(_ group: BackupRestoreReport.SkippedGroup) -> String {
        let name = labelLine(group.label)
        let detail = switch group.reason {
        case .alreadyHere:
            String(localized: "skipped, already on this Mac")
        case .overMemberLimit(let members, let limit):
            String(localized: "not restored, it has \(String(members)) sources and the limit is \(String(limit))")
        case .conflict:
            String(localized: "not restored, a source in it has another risk level")
        }
        return "\(name): \(detail)"
    }

    static func exportError(_ error: any Error) -> String {
        if let unreadable = error as? BackupUnreadableSource {
            return String(localized: "Nothing was exported: the key of \(line(unreadable.item)) cannot be read. Remove or import that source again, then export.")
        }
        switch error {
        case BackupError.nothingToExport: return String(localized: "There is nothing to back up.")
        case BackupError.noBiometry: return String(localized: "This Mac has no Touch ID.")
        case BackupError.cancelled: return String(localized: "Cancelled. Nothing was exported.")
        default: return String(localized: "Export failed. Nothing was written.")
        }
    }

    static func openError(_ error: any Error) -> String {
        if let parse = error as? RecoveryKey.ParseError {
            switch parse {
            case .empty:
                return String(localized: "Enter the recovery key.")
            case .invalidCharacter(let character):
                return String(localized: "Typo in the recovery key: it never contains \"\(String(character))\" (only A–Z and 2–7).")
            case .wrongLength(let count):
                return String(localized: "A recovery key has \(String(RecoveryKey.characterCount)) characters, this has \(String(count)).")
            case .checksumMismatch:
                return String(localized: "Typo in the recovery key: its checksum does not match.")
            }
        }
        switch error {
        case BackupError.notABackup:
            return String(localized: "That file is not a Gate425 backup.")
        case BackupError.unsupportedVersion:
            return String(localized: "This backup was made by a newer version of Gate425.")
        case BackupError.wrongKeyOrDamaged:
            return String(localized: "The recovery key does not open this file: it belongs to another backup, or the file is damaged. Nothing was changed.")
        default:
            return String(localized: "The backup is damaged. Nothing was changed.")
        }
    }

    static func restoreError(_ error: any Error) -> String {
        switch error {
        case BackupError.noBiometry: String(localized: "This Mac has no Touch ID.")
        case BackupError.cancelled: String(localized: "Cancelled. Nothing was changed.")
        default: String(localized: "The backup is damaged. Nothing was changed.")
        }
    }

    static func writeError(_ error: any Error) -> String {
        if error is GitHubAppListError { return UIFormatting.vaultErrorSentence(error) }
        switch error {
        case VaultError.noBiometry: return String(localized: "This Mac has no Touch ID.")
        case VaultError.authorizationRequired: return String(localized: "Touch ID did not open the keychain item.")
        case VaultError.missingEntitlement: return String(localized: "This build cannot use the keychain.")
        case VaultError.keychain(let status):
            return String(localized: "The keychain refused it (status \(String(status))).")
        default: return String(localized: "It could not be written.")
        }
    }
}
