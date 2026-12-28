import SwiftUI

// MARK: - Add / replace sheet

struct ImportInfisicalIdentitySheet: View {
    @FocusState private var hostFocused: Bool
    let appDelegate: Gate425AppDelegate
    let replacing: InfisicalIdentityRecord?
    let scrolls: Bool
    let onImported: (InfisicalIdentityRecord) -> Void

    @Environment(\.dismiss) private var dismiss
    @Environment(\.settingsSourceImportContext) private var context
    @State private var host: String
    @State private var clientId: String = ""
    @State private var clientSecret: String = ""
    @State private var organizationSlug: String = ""
    @State private var allowedSecretsJSON = ""
    @State private var alias: String
    @State private var isImporting = false
    @State private var highRisk = false
    @State private var errorMessage: String?
    @State private var usesPassword = false

    init(
        appDelegate: Gate425AppDelegate,
        replacing: InfisicalIdentityRecord?,
        scrolls: Bool = true,
        onImported: @escaping (InfisicalIdentityRecord) -> Void
    ) {
        self.appDelegate = appDelegate
        self.replacing = replacing
        self.scrolls = scrolls
        self.onImported = onImported
        _host = State(initialValue: replacing?.displayHost ?? InfisicalIdentityImporter.defaultHost)
        _alias = State(initialValue: replacing?.alias ?? "")
    }

    var body: some View {
        SettingsSheetScaffold(
            title: replacing == nil ? String(localized: "Add Source") : String(localized: "Replace Infisical identity"),
            scrolls: scrolls
        ) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                if replacing == nil, let context {
                    SettingsSourceTypeSelector(selection: context.kind, isEnabled: !isImporting)
                }
                HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                    SettingsFormField(String(localized: "Host")) {
                        TextField(InfisicalIdentityImporter.defaultHost, text: $host)
                            .focused($hostFocused)
                            .textFieldStyle(.plain).font(Theme.Typography.monoSM)
                    }
                    SettingsFormField(String(localized: "Name")) {
                        TextField("e.g. prod-ci", text: $alias)
                            .textFieldStyle(.plain).font(Theme.Typography.bodyMD)
                    }
                }
                HStack(alignment: .top, spacing: Theme.Spacing.gutterMD) {
                    SettingsFormField(String(localized: "Client ID")) {
                        TextField("Client ID", text: $clientId)
                            .textFieldStyle(.plain).font(Theme.Typography.monoSM)
                    }
                    SettingsFormField(String(localized: "Client Secret")) {
                        SecureField("Client Secret", text: $clientSecret)
                            .textFieldStyle(.plain).font(Theme.Typography.monoSM)
                    }
                }
                SettingsFormField(String(localized: "Organization slug (optional)")) {
                    TextField("Organization slug", text: $organizationSlug)
                        .textFieldStyle(.plain).font(Theme.Typography.bodyMD)
                }
                if replacing != nil {
                    Text("Existing allowed secrets, if any, are kept unless replaced in Advanced.")
                        .font(Theme.Typography.bodySM).foregroundStyle(Theme.Colors.onSurfaceVariant)
                }
                DisclosureGroup("Advanced") {
                    SettingsFormField(String(localized: "Allowed secrets (optional JSON)")) {
                        TextField(replacing == nil
                                  ? String(localized: "Blank uses the identity’s Infisical access.")
                                  : String(localized: "Blank keeps the current allowed secrets."),
                                  text: $allowedSecretsJSON, axis: .vertical)
                            .textFieldStyle(.plain).font(Theme.Typography.monoSM).lineLimit(2...5)
                    }
                }
                SettingsRiskAndLabelRow(isHighRisk: $highRisk)
                if let errorMessage {
                    Text(errorMessage).font(Theme.Typography.bodyMD).foregroundStyle(Theme.Colors.error)
                }
            }
        } footer: {
            SettingsSealFooter(usesPassword: usesPassword,
                primaryTitle: isImporting ? String(localized: "Importing…") : String(localized: "Seal & Import"),
                isPrimaryEnabled: !isImporting && canSubmit, isCancelEnabled: !isImporting,
                onCancel: { clearSecretField(); dismiss() }, onPrimary: { Task { await runImport() } })
        }
        .settingsInitialFieldFocus($hostFocused)
        .onDisappear { clearSecretField() }
        .task {
            usesPassword = ApprovalProtection.system().asksPassword(for: replacing?.atRestMode)
            if let replacing { highRisk = await appDelegate.isHighRisk(replacing.id) }
        }
    }

    private var canSubmit: Bool {
        !clientId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !clientSecret.isEmpty
            && !alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }


    private func runImport() async {
        isImporting = true
        defer { isImporting = false }
        var secretData = Data(clientSecret.utf8)
        clearSecretField()
        let secret = SecretBytes.consuming(&secretData)
        do {
            let record = try await appDelegate.importInfisicalIdentity(
                host: host,
                clientId: clientId,
                clientSecret: secret,
                organizationSlug: organizationSlug,
                alias: alias,
                allowedSecretsJSON: allowedSecretsJSON,
                replacing: replacing?.id
            )
            await appDelegate.setHighRisk(record.id, highRisk)
            onImported(record)
            dismiss()
        } catch {
            errorMessage = UIFormatting.sentence(
                error, usesPassword: usesPassword, otherwise: UIFormatting.infisicalErrorSentence
            )
        }
    }

    private func clearSecretField() {
        clientSecret = ""
    }
}
