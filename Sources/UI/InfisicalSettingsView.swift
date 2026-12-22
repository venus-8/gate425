import SwiftUI

/// Settings → Infisical: list of machine identities, add/replace/remove.
struct InfisicalSettingsView: View {
    let appDelegate: Gate425AppDelegate

    @State private var identities: [InfisicalIdentityRecord] = []
    @State private var statusMessage: String?
    @State private var statusIsError = false
    @State private var showAddSheet = false
    @State private var replaceTarget: InfisicalIdentityRecord?
    @State private var renameTarget: InfisicalIdentityRecord?
    @State private var removeTarget: InfisicalIdentityRecord?

    var body: some View {
        InfisicalSettingsContent(
            identities: identities,
            statusMessage: statusMessage,
            statusIsError: statusIsError,
            onAdd: { showAddSheet = true },
            onReplace: { replaceTarget = $0 },
            onRename: { renameTarget = $0 },
            onRemove: { removeTarget = $0 }
        )
        .task { reload() }
        .sheet(isPresented: $showAddSheet) {
            ImportInfisicalIdentitySheet(appDelegate: appDelegate, replacing: nil) { record in
                statusMessage = UIFormatting.infisicalImportSuccessLine(record)
                statusIsError = false
                reload()
            }
        }
        .sheet(item: $replaceTarget) { target in
            ImportInfisicalIdentitySheet(appDelegate: appDelegate, replacing: target) { record in
                statusMessage = UIFormatting.infisicalImportSuccessLine(record)
                statusIsError = false
                reload()
            }
        }
        .sheet(item: $renameTarget) { target in
            RenameAliasSheet(
                title: String(localized: "Rename Infisical identity"),
                fieldTitle: String(localized: "Alias (optional)"),
                placeholder: target.displayHost,
                touchIDNote: String(localized: "Touch ID will confirm the new name. The client secret stays as it is and live grants keep running."),
                initialAlias: target.alias ?? "",
                allowsEmpty: true,
                errorSentence: UIFormatting.infisicalErrorSentence
            ) { alias in
                let record = try await appDelegate.renameInfisicalIdentity(target.id, alias: alias)
                statusMessage = String(localized: "Renamed to \(record.displayName).")
                statusIsError = false
                reload()
            }
        }
        .confirmationDialog(
            "Remove \(removeTarget?.displayName ?? String(localized: "this identity"))?",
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
            Text("Its client secret is deleted from this Mac. Live grants end.")
        }
    }

    private func reload() {
        identities = appDelegate.infisicalIdentities()
    }

    private func remove(_ identity: InfisicalIdentityRecord) async {
        removeTarget = nil
        do {
            try await appDelegate.removeInfisicalIdentity(identity.id)
            statusMessage = String(localized: "Removed \(identity.displayName).")
            statusIsError = false
            reload()
        } catch {
            statusMessage = UIFormatting.infisicalErrorSentence(error)
            statusIsError = true
        }
    }
}

// MARK: - Content (renderable)

/// Presentational Infisical pane; fixture-friendly for ImageRenderer tests.
struct InfisicalSettingsContent: View {
    let identities: [InfisicalIdentityRecord]
    let statusMessage: String?
    let statusIsError: Bool
    /// `false` for ImageRenderer snapshots (ScrollView lays out empty there).
    var scrolls: Bool = true
    let onAdd: () -> Void
    let onReplace: (InfisicalIdentityRecord) -> Void
    let onRename: (InfisicalIdentityRecord) -> Void
    let onRemove: (InfisicalIdentityRecord) -> Void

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
            identitiesSection
            if let statusMessage {
                Text(statusMessage)
                    .font(Theme.Typography.bodyMD)
                    .foregroundStyle(statusIsError ? Theme.Colors.error : Theme.Colors.onSurfaceVariant)
                    .textSelection(.enabled)
            }
        }
        .padding(Theme.Spacing.gutterXL)
    }

    private var identitiesSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack {
                SettingsChrome.sectionHeader(String(localized: "Infisical Identities"))
                Spacer(minLength: Theme.Spacing.gutterSM)
                SettingsOutlineButton(
                    title: String(localized: "Add identity…"),
                    systemImage: "plus",
                    action: onAdd
                )
                .help("Add an Infisical machine identity")
            }

            if identities.isEmpty {
                SettingsGroupedCard {
                    Text("No Infisical identities yet. Add one to import a machine identity.")
                        .font(Theme.Typography.bodyMD)
                        .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        .padding(Theme.Spacing.gutterLG)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                SettingsGroupedCard {
                    ForEach(Array(identities.enumerated()), id: \.element.id) { index, identity in
                        if index > 0 { SettingsCardDivider() }
                        InfisicalIdentityRow(
                            identity: identity,
                            onReplace: { onReplace(identity) },
                            onRename: { onRename(identity) },
                            onRemove: { onRemove(identity) }
                        )
                    }
                }
            }

            Text("In Infisical, set this identity's Access Token TTL to 3600 seconds or less. gate425 revokes tokens when a grant ends, but a token issued before gate425 quits lives until its TTL.")
                .font(Theme.Typography.bodySM)
                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                .padding(.horizontal, Theme.Spacing.gutterXS)
        }
    }
}

// MARK: - Row

private struct InfisicalIdentityRow: View {
    let identity: InfisicalIdentityRecord
    let onReplace: () -> Void
    let onRename: () -> Void
    let onRemove: () -> Void

    var body: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                Text(identity.displayName)
                    .font(Theme.Typography.titleSM)
                    .foregroundStyle(Theme.Colors.onSurface)
                Text(identity.displayHost)
                    .font(Theme.Typography.monoSM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .textSelection(.enabled)
                IdentityUIDLine(uid: identity.uidText)
                Text(UIFormatting.infisicalImportedLine(at: identity.importedAt))
                    .font(Theme.Typography.bodySM)
                    .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    .monospacedDigit()
            }
            Spacer(minLength: Theme.Spacing.gutterSM)
            HStack(spacing: Theme.Spacing.gutterXS) {
                SettingsOutlineButton(title: String(localized: "Rename"), action: onRename)
                SettingsOutlineButton(title: String(localized: "Replace"), action: onReplace)
                SettingsOutlineButton(title: String(localized: "Remove"), role: .destructive, action: onRemove)
            }
        }
        .padding(Theme.Spacing.gutterLG)
    }
}

// MARK: - Add / replace sheet

struct ImportInfisicalIdentitySheet: View {
    let appDelegate: Gate425AppDelegate
    let replacing: InfisicalIdentityRecord?
    let onImported: (InfisicalIdentityRecord) -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var host: String
    @State private var clientId: String = ""
    @State private var clientSecret: String = ""
    @State private var organizationSlug: String = ""
    @State private var allowedSecretsJSON = ""
    @State private var alias: String
    @State private var isImporting = false
    @State private var highRisk = false
    @State private var errorMessage: String?

    init(
        appDelegate: Gate425AppDelegate,
        replacing: InfisicalIdentityRecord?,
        onImported: @escaping (InfisicalIdentityRecord) -> Void
    ) {
        self.appDelegate = appDelegate
        self.replacing = replacing
        self.onImported = onImported
        _host = State(initialValue: replacing?.displayHost ?? InfisicalIdentityImporter.defaultHost)
        _alias = State(initialValue: replacing?.alias ?? "")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(replacing == nil
                     ? String(localized: "Add Infisical Identity")
                     : String(localized: "Replace Infisical identity"))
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
                fieldBlock(title: String(localized: "Host")) {
                    TextField(InfisicalIdentityImporter.defaultHost, text: $host)
                        .textFieldStyle(.plain)
                        .font(Theme.Typography.monoSM)
                }

                fieldBlock(title: String(localized: "Client ID")) {
                    TextField("Client ID", text: $clientId)
                        .textFieldStyle(.plain)
                        .font(Theme.Typography.monoSM)
                }

                fieldBlock(title: String(localized: "Client Secret")) {
                    SecureField("Client Secret", text: $clientSecret)
                        .textFieldStyle(.plain)
                        .font(Theme.Typography.monoSM)
                }

                fieldBlock(title: String(localized: "Organization slug (optional)")) {
                    TextField("Organization slug", text: $organizationSlug)
                        .textFieldStyle(.plain)
                        .font(Theme.Typography.bodyMD)
                }

                fieldBlock(title: String(localized: "Alias (optional)")) {
                    TextField("e.g. prod-ci", text: $alias)
                        .textFieldStyle(.plain)
                        .font(Theme.Typography.bodyMD)
                }

                fieldBlock(title: String(localized: "Allowed secrets (optional JSON)")) {
                    TextField(
                        replacing == nil
                            ? String(localized: "Blank uses the identity’s Infisical access.")
                            : String(localized: "Blank keeps the current allowed secrets."),
                        text: $allowedSecretsJSON,
                        axis: .vertical
                    )
                    .textFieldStyle(.plain)
                    .font(Theme.Typography.monoSM)
                    .lineLimit(2...5)
                }

                HighRiskSourceField(isOn: $highRisk)

                HStack(alignment: .top, spacing: Theme.Spacing.gutterSM) {
                    Image(systemName: "touchid")
                        .font(.system(size: Theme.Layout.settingsActionGlyphPointSize))
                        .foregroundStyle(Theme.Colors.primary)
                    Text("Touch ID seals this identity in the keychain. Reveal the saved client secret later with a separate Touch ID confirmation.")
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
                SettingsOutlineButton(title: String(localized: "Cancel")) {
                    clearSecretField()
                    dismiss()
                }
                Spacer()
                SettingsPrimaryButton(
                    title: isImporting
                        ? String(localized: "Importing…")
                        : String(localized: "Import"),
                    isEnabled: !isImporting && canSubmit
                ) {
                    Task { await runImport() }
                }
            }
            .padding(.horizontal, Theme.Spacing.gutterLG)
            .padding(.vertical, Theme.Spacing.gutterMD)
            .background(Theme.Colors.surfaceContainerLow)
        }
        .frame(minWidth: Theme.Layout.settingsImportSheetMinWidth)
        .background(Theme.Colors.card)
        .onDisappear { clearSecretField() }
        .task {
            if let replacing { highRisk = await appDelegate.isHighRisk(replacing.id) }
        }
    }

    private var canSubmit: Bool {
        !clientId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !clientSecret.isEmpty
    }

    private func fieldBlock<Content: View>(title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
            Text(title)
                .font(Theme.Typography.labelLG)
                .foregroundStyle(Theme.Colors.onSurface)
            content()
                .padding(.horizontal, Theme.Spacing.gutterMD)
                .padding(.vertical, Theme.Spacing.gutterXS)
                .background(Theme.Colors.surfaceContainerLow)
                .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                        .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                )
        }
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
            errorMessage = UIFormatting.infisicalErrorSentence(error)
        }
    }

    private func clearSecretField() {
        clientSecret = ""
    }
}
