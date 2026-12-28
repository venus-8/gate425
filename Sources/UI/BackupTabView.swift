import SwiftUI

struct BackupTabView: View {
    let appDelegate: Gate425AppDelegate
    var scrolls = true
    @AppStorage(AppModeSetting.defaultsKey) private var modeRaw = AppMode.gate.rawValue
    @State private var showExport = false
    @State private var selection: BackupRestoreSelection?
    @State private var openError: String?
    @State private var metadata = BackupExportMetadata.load()

    private var unavailable: Bool { AppMode(rawValue: modeRaw) == .relay }

    var body: some View {
        Group {
            if scrolls { ScrollView { content } } else { content }
        }
        .background(Theme.Colors.surface)
        .sheet(isPresented: $showExport) {
            ExportBackupSheet(service: appDelegate.backupService()) { file in
                let saved = BackupExportMetadata(file: file)
                saved.save()
                metadata = saved
            }
        }
        .sheet(item: $selection) { selected in
            RestoreBackupSheet(service: appDelegate.backupService(), selection: selected) { }
        }
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.section) {
            if unavailable {
                Text("This Mac is a relay client and holds no keys. Export and restore on the gate Mac.")
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
            }
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
                SettingsChrome.sectionHeader(String(localized: "Export Backup"))
                SettingsGroupedCard {
                    VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                        HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                                Text("Encrypted vault archive").font(Theme.Typography.titleSM)
                                Text("Includes Touch ID–protected sources and their keys, high-risk marks, and labels. Excludes password-approved sources and other app data.")
                                    .font(Theme.Typography.bodySM).foregroundStyle(Theme.Colors.onSurfaceVariant)
                            }
                            Spacer()
                            SettingsPrimaryButton(title: String(localized: "Export Backup…"), isEnabled: !unavailable) { showExport = true }
                        }
                        if let metadata {
                            SettingsCardDivider()
                            HStack {
                                Text("Last exported: \(metadata.date.formatted(date: .abbreviated, time: .shortened))")
                                    .font(Theme.Typography.bodySM).foregroundStyle(Theme.Colors.onSurfaceVariant)
                                Spacer()
                                CopyableText(metadata.sha256, display: metadata.displayChecksum, help: LocalizedStringKey("Click to copy checksum"))
                            }
                        }
                    }.padding(Theme.Spacing.gutterLG)
                }
            }
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
                SettingsChrome.sectionHeader(String(localized: "Restore from Backup"))
                SettingsGroupedCard {
                    HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                            Text("Import and re-seal on this Mac").font(Theme.Typography.titleSM)
                            Text("Existing sources are kept. Nothing already on this Mac is overwritten.")
                                .font(Theme.Typography.bodySM).foregroundStyle(Theme.Colors.onSurfaceVariant)
                        }
                        Spacer()
                        SettingsOutlineButton(title: String(localized: "Restore from Backup…")) {
                            openError = nil
                            do { selection = try BackupPanels.open() }
                            catch { openError = BackupFormatting.openError(error) }
                        }.disabled(unavailable)
                    }.padding(Theme.Spacing.gutterLG)
                }
            }
            if let openError {
                Text(openError).font(Theme.Typography.bodySM).foregroundStyle(Theme.Colors.error)
            }
            Label("Backup files use AES-256-GCM. A random recovery key is shown once. Touch ID authorizes access before source keys are read.", systemImage: "checkmark.shield")
                .font(Theme.Typography.bodySM).foregroundStyle(Theme.Colors.onSurfaceVariant)
                .padding(Theme.Spacing.gutterLG)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.Colors.settingsNoticeFill, in: RoundedRectangle(cornerRadius: Theme.Radius.md))
        }.padding(Theme.Spacing.gutterXL)
    }
}
