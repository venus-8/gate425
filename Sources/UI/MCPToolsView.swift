import AppKit
import SwiftUI

/// One MCP tool as Settings shows it. Built from `Gate425MCPTools.definitions()`, never a second list.
struct MCPToolDisplayRow: Equatable, Identifiable {
    var id: String { name }
    let name: String
    let description: String
    let parameters: [MCPParameterDisplayRow]
}

/// One tool parameter: name, JSON Schema type, description, required/optional.
struct MCPParameterDisplayRow: Equatable, Identifiable {
    var id: String { name }
    let name: String
    let typeText: String
    let description: String
    let isRequired: Bool
}

/// Client presets for the Connect snippet switcher (Stitch screen 6). Snippets point at the
/// installed app’s embedded `gate425`; product names are fixed labels, not localized data.
enum MCPClientPreset: String, CaseIterable, Identifiable {
    case claudeCode
    case codex
    case cursor
    case grok
    case json

    var id: String { rawValue }

    /// Installed-app path every register snippet targets.
    static let installedBinaryPath = "/Applications/Gate425.app/Contents/MacOS/gate425"

    /// Whether `path` exists and is executable — the datum the ready/caution badge shows.
    static func isInstalledBinaryReady(
        at path: String = installedBinaryPath,
        fileManager: FileManager = .default
    ) -> Bool {
        fileManager.isExecutableFile(atPath: path)
    }

    var title: String {
        switch self {
        case .claudeCode: String(localized: "Claude Code")
        case .codex: "Codex"
        case .cursor: String(localized: "Cursor")
        case .grok: String(localized: "Grok")
        case .json: String(localized: "JSON")
        }
    }

    var hint: String {
        switch self {
        case .claudeCode: String(localized: "Run once in Terminal")
        case .codex: String(localized: "Run once in Terminal")
        case .cursor: String(localized: "Add to ~/.cursor/mcp.json")
        // Grok also scans ~/.claude.json when [compat.claude] mcps is on (default); a Claude Code user-scope add can already cover it.
        case .grok: String(localized: "Run once in Terminal. Also loads MCP servers from ~/.claude.json ([compat.claude]).")
        case .json: String(localized: "Generic MCP stdio entry")
        }
    }

    var snippet: String {
        switch self {
        case .claudeCode:
            "claude mcp add --scope user gate425 -- \(Self.installedBinaryPath) mcp"
        case .codex:
            "codex mcp add gate425 -- \(Self.installedBinaryPath) mcp"
        case .cursor:
            "\"gate425\": { \"command\": \"\(Self.installedBinaryPath)\", \"args\": [\"mcp\"] }"
        // Form follows `grok mcp add --help`.
        case .grok:
            "grok mcp add --scope user gate425 -- \(Self.installedBinaryPath) mcp"
        case .json:
            "{ \"mcpServers\": { \"gate425\": { \"command\": \"\(Self.installedBinaryPath)\", \"args\": [\"mcp\"] } } }"
        }
    }
}

/// Badge copy for the installed-binary check on Settings › MCP.
enum MCPInstalledBinaryBadge {
    static let readyTitle = String(localized: "MCP binary ready")
    static let missingTitle = String(localized: "Not in /Applications: install Gate425 there first")

    static func title(ready: Bool) -> String {
        ready ? readyTitle : missingTitle
    }
}

/// Read-only adapter: `definitions()` dictionaries → display rows for `MCPToolsView`.
enum MCPToolsDisplayAdapter {
    /// Claude Code registration line. Kept for callers/tests; UI uses `MCPClientPreset`.
    static let registerCommand = MCPClientPreset.claudeCode.snippet

    static func rows(from definitions: [[String: Any]]) -> [MCPToolDisplayRow] {
        definitions.compactMap { tool in
            guard let name = tool["name"] as? String else { return nil }
            let description = tool["description"] as? String ?? ""
            let schema = tool["inputSchema"] as? [String: Any] ?? [:]
            let properties = schema["properties"] as? [String: Any] ?? [:]
            let requiredNames = Set(schema["required"] as? [String] ?? [])
            let parameters = properties.keys.sorted().map { key in
                let prop = properties[key] as? [String: Any] ?? [:]
                return MCPParameterDisplayRow(
                    name: key,
                    typeText: typeText(of: prop),
                    description: prop["description"] as? String ?? "",
                    isRequired: requiredNames.contains(key)
                )
            }
            return MCPToolDisplayRow(name: name, description: description, parameters: parameters)
        }
    }

    private static func typeText(of property: [String: Any]) -> String {
        property["type"] as? String ?? "?"
    }
}

/// Settings › MCP (Stitch screen 6): per-client register snippets + read-only tool catalog.
/// Dry-run playground (forms, payload preview, Test Call) is left out: sample tool names and
/// approval simulation are illustration; the app has no dry-run caller.
/// Tool names come from `Gate425MCPTools.definitions()` (`catalog`, `github_token`, `infisical_token`, `kubernetes_token`, `kv_env`, `repositories`, `status`).
struct MCPToolsView: View {
    private let tools: [MCPToolDisplayRow]
    /// `false` for ImageRenderer snapshots (ScrollView lays out empty there).
    var scrolls: Bool = true
    /// When non-nil, tests inject ready/missing; otherwise the live `/Applications` check.
    private let binaryReadyOverride: Bool?

    @State private var selectedClient: MCPClientPreset = .claudeCode
    @State private var didCopy = false
    @State private var isBinaryReady: Bool
    private let tokenFolder: TokenFolderStore
    @State private var folderState: TokenFolderState
    @State private var didFailToChoose = false

    init(
        tools: [MCPToolDisplayRow] = MCPToolsDisplayAdapter.rows(from: Gate425MCPTools.definitions()),
        scrolls: Bool = true,
        isInstalledBinaryReady: Bool? = nil,
        tokenFolder: TokenFolderStore = TokenFolderStore()
    ) {
        self.tools = tools
        self.scrolls = scrolls
        self.binaryReadyOverride = isInstalledBinaryReady
        self.tokenFolder = tokenFolder
        _folderState = State(initialValue: tokenFolder.state())
        _isBinaryReady = State(
            initialValue: isInstalledBinaryReady ?? MCPClientPreset.isInstalledBinaryReady()
        )
    }

    var body: some View {
        Group {
            if scrolls {
                ScrollView { column }
            } else {
                column
            }
        }
        .background(Theme.Colors.surface)
        .onAppear {
            refreshBinaryReady()
            folderState = tokenFolder.state()
        }
    }

    private func refreshBinaryReady() {
        if let binaryReadyOverride {
            isBinaryReady = binaryReadyOverride
        } else {
            isBinaryReady = MCPClientPreset.isInstalledBinaryReady()
        }
    }

    private var column: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.section) {
            connectSection
            tokenFilesSection
            toolsSection
            docsFooter
        }
        .padding(Theme.Spacing.gutterXL)
    }

    // MARK: - Connect an AI Client

    private var connectSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack(alignment: .center, spacing: Theme.Spacing.gutterSM) {
                SettingsChrome.sectionHeader(String(localized: "Connect an AI Client"))
                Spacer(minLength: Theme.Spacing.gutterSM)
                mcpBinaryStatusBadge
            }

            SettingsGroupedCard {
                VStack(alignment: .leading, spacing: Theme.Spacing.gutterMD) {
                    HStack(alignment: .center, spacing: Theme.Spacing.gutterSM) {
                        clientSwitcher
                        Spacer(minLength: Theme.Spacing.gutterSM)
                        Text(selectedClient.hint)
                            .font(Theme.Typography.bodySM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                    }

                    HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
                        Text(selectedClient.snippet)
                            .font(Theme.Typography.monoSM)
                            .foregroundStyle(Theme.Colors.onSurface)
                            .textSelection(.enabled)
                            .lineLimit(2)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        SettingsOutlineButton(
                            title: didCopy ? String(localized: "Copied") : String(localized: "Copy"),
                            systemImage: "doc.on.doc"
                        ) {
                            copySelectedSnippet()
                        }
                    }
                    .padding(.horizontal, Theme.Spacing.gutterMD)
                    .padding(.vertical, Theme.Spacing.gutterSM)
                    .background(Theme.Colors.surfaceContainerLow)
                    .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                            .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
                    )
                }
                .padding(Theme.Spacing.gutterLG)
            }
        }
    }

    private var mcpBinaryStatusBadge: some View {
        HStack(spacing: Theme.Spacing.gutterXS) {
            Circle()
                .fill(isBinaryReady ? Theme.Colors.success : Theme.Colors.warning)
                .frame(
                    width: Theme.Layout.settingsBadgeDotSize,
                    height: Theme.Layout.settingsBadgeDotSize
                )
            Text(MCPInstalledBinaryBadge.title(ready: isBinaryReady))
                .font(Theme.Typography.labelSM)
                .foregroundStyle(
                    isBinaryReady
                        ? Theme.Colors.onSuccessContainer
                        : Theme.Colors.onWarningContainer
                )
        }
        .padding(.horizontal, Theme.Spacing.gutterSM)
        .padding(.vertical, Theme.Spacing.gutterXXS)
        .background(
            isBinaryReady
                ? Theme.Colors.successContainer
                : Theme.Colors.warningContainer
        )
        .clipShape(Capsule())
    }

    private var clientSwitcher: some View {
        HStack(spacing: Theme.Spacing.gutterXXS) {
            ForEach(MCPClientPreset.allCases) { client in
                Button {
                    selectedClient = client
                } label: {
                    Text(client.title)
                        .font(Theme.Typography.labelSM)
                        .foregroundStyle(
                            selectedClient == client
                                ? Theme.Colors.onSurface
                                : Theme.Colors.onSurfaceVariant
                        )
                        .padding(.horizontal, Theme.Spacing.gutterSM)
                        .padding(.vertical, Theme.Spacing.gutterXXS + 2)
                        .background(
                            selectedClient == client
                                ? Theme.Colors.surfaceContainerLowest
                                : Color.clear
                        )
                        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
                }
                .buttonStyle(.plain)
            }
        }
        .padding(Theme.Spacing.gutterXXS)
        .background(Theme.Colors.surfaceContainer)
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
                .stroke(Theme.Colors.outlineVariant, lineWidth: Theme.Layout.hairline)
        )
    }

    // MARK: - Token files

    private var tokenFilesSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            SettingsChrome.sectionHeader(String(localized: "Token files"))

            SettingsGroupedCard {
                HStack(alignment: .center, spacing: Theme.Spacing.gutterMD) {
                    VStack(alignment: .leading, spacing: Theme.Spacing.gutterXXS) {
                        tokenFolderValue
                        Text("delivery=file writes short-lived tokens into gate425-tokens inside this folder. Expired files are deleted.")
                            .font(Theme.Typography.bodySM)
                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                            .fixedSize(horizontal: false, vertical: true)
                        if didFailToChoose {
                            Text("Could not keep access to that folder.")
                                .font(Theme.Typography.bodySM)
                                .foregroundStyle(Theme.Colors.onWarningContainer)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    SettingsOutlineButton(
                        title: folderState == .notChosen
                            ? String(localized: "Choose Folder…")
                            : String(localized: "Change Folder…"),
                        systemImage: "folder"
                    ) {
                        chooseTokenFolder()
                    }
                    .accessibilityIdentifier("mcp.tokenFolder.choose")
                }
                .padding(Theme.Spacing.gutterLG)
            }
        }
    }

    @ViewBuilder
    private var tokenFolderValue: some View {
        switch folderState {
        case .notChosen:
            Text("No folder chosen")
                .font(Theme.Typography.labelLG)
                .foregroundStyle(Theme.Colors.onSurface)
        case .unavailable:
            Text("The chosen folder is unavailable")
                .font(Theme.Typography.labelLG)
                .foregroundStyle(Theme.Colors.onWarningContainer)
        case .chosen(let path):
            Text(verbatim: path)
                .font(Theme.Typography.monoSM)
                .foregroundStyle(Theme.Colors.onSurface)
                .textSelection(.enabled)
                .lineLimit(2)
                .truncationMode(.middle)
        }
    }

    @MainActor
    private func chooseTokenFolder() {
        switch TokenFolderPicker.run(tokenFolder) {
        case .cancelled: return
        case .chosen: didFailToChoose = false
        case .failed: didFailToChoose = true
        }
        folderState = tokenFolder.state()
    }

    // MARK: - Tools catalog (kept; playground left out)

    private var toolsSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
            HStack {
                SettingsChrome.sectionHeader(String(localized: "Exposed MCP Tools (Read-Only)"))
                Spacer(minLength: Theme.Spacing.gutterSM)
                SettingsChrome.sectionCaption(UIFormatting.mcpToolsCountCaption(tools.count))
            }

            SettingsGroupedCard {
                ForEach(Array(tools.enumerated()), id: \.element.id) { index, tool in
                    if index > 0 { SettingsCardDivider() }
                    VStack(alignment: .leading, spacing: Theme.Spacing.gutterSM) {
                        Text(tool.name)
                            .font(Theme.Typography.monoSM)
                            .foregroundStyle(Theme.Colors.primary)

                        Text(tool.description)
                            .font(Theme.Typography.bodyMD)
                            .foregroundStyle(Theme.Colors.onSurface)
                            .fixedSize(horizontal: false, vertical: true)

                        SettingsCardDivider()

                        if tool.parameters.isEmpty {
                            Text("No parameters")
                                .font(Theme.Typography.monoSM)
                                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                        } else {
                            VStack(alignment: .leading, spacing: Theme.Spacing.gutterXS) {
                                ForEach(tool.parameters) { param in
                                    HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.gutterMD) {
                                        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.gutterSM) {
                                            Text(param.name)
                                                .font(Theme.Typography.monoSM)
                                                .foregroundStyle(Theme.Colors.onSurface)
                                            Text(param.typeText)
                                                .font(Theme.Typography.monoSM)
                                                .foregroundStyle(Theme.Colors.onSurfaceVariant)
                                        }
                                        Spacer(minLength: Theme.Spacing.gutterMD)
                                        Text(param.isRequired ? String(localized: "required") : String(localized: "optional"))
                                            .font(Theme.Typography.labelSM)
                                            .foregroundStyle(
                                                param.isRequired
                                                    ? Theme.Colors.primary
                                                    : Theme.Colors.onSurfaceVariant
                                            )
                                    }
                                    if !param.description.isEmpty {
                                        Text(param.description)
                                            .font(Theme.Typography.bodySM)
                                            .foregroundStyle(Theme.Colors.onSurfaceVariant)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                }
                            }
                        }
                    }
                    .padding(Theme.Spacing.gutterLG)
                }
            }
        }
    }

    private var docsFooter: some View {
        Text("Agents discover full MCP schemas automatically on connect.")
            .font(Theme.Typography.bodySM)
            .foregroundStyle(Theme.Colors.onSurfaceVariant)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.top, Theme.Spacing.gutterXS)
            .overlay(alignment: .top) {
                Rectangle()
                    .fill(Theme.Colors.outlineVariant)
                    .frame(height: Theme.Layout.hairline)
            }
    }

    @MainActor
    private func copySelectedSnippet() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(selectedClient.snippet, forType: .string)
        didCopy = true
        Task {
            try? await Task.sleep(for: .seconds(1))
            didCopy = false
        }
    }
}
