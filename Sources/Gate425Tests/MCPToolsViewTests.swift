import Foundation
import Testing
@testable import Gate425

struct MCPToolsViewTests {
    @Test func displayRowsMatchDefinitionsCountAndNames() {
        let definitions = Gate425MCPTools.definitions()
        let rows = MCPToolsDisplayAdapter.rows(from: definitions)
        #expect(rows.count == definitions.count)
        let definitionNames = definitions.compactMap { $0["name"] as? String }
        #expect(rows.map(\.name) == definitionNames)
        // Names come from definitions only — never a second hard-coded list (parallel tool adds).
        #expect(!rows.isEmpty)
        #expect(rows.contains { $0.name == "catalog" })
        #expect(rows.contains { $0.name == "github_token" })
        #expect(rows.contains { $0.name == "infisical_token" })
        #expect(rows.contains { $0.name == "repositories" })
        #expect(rows.contains { $0.name == "status" })
    }

    @Test func displayRowsCarryParameterTypesAndRequiredFlags() throws {
        let rows = MCPToolsDisplayAdapter.rows(from: Gate425MCPTools.definitions())
        let catalog = try #require(rows.first { $0.name == "catalog" })
        #expect(catalog.parameters.map(\.name) == ["reason"])
        #expect(catalog.parameters[0].isRequired)

        let token = try #require(rows.first { $0.name == "github_token" })
        let reason = try #require(token.parameters.first { $0.name == "reason" })
        #expect(reason.isRequired)
        #expect(reason.typeText == "string")
        let owner = try #require(token.parameters.first { $0.name == "owner" })
        #expect(owner.isRequired)
        let repo = try #require(token.parameters.first { $0.name == "repo" })
        #expect(!repo.isRequired)
        // Permissions or preset satisfies the requirement, so neither is schema-required;
        // the MCP layer refuses a call with neither (`permissions_required`).
        let permissions = try #require(token.parameters.first { $0.name == "permissions" })
        #expect(!permissions.isRequired)
        #expect(permissions.typeText == "object")
        let preset = try #require(token.parameters.first { $0.name == "preset" })
        #expect(!preset.isRequired)
        #expect(preset.typeText == "string")
        let repos = try #require(token.parameters.first { $0.name == "repos" })
        #expect(!repos.isRequired)
        #expect(repos.typeText == "array")
        let ttl = try #require(token.parameters.first { $0.name == "ttl_seconds" })
        #expect(ttl.typeText == "integer")
        let delivery = try #require(token.parameters.first { $0.name == "delivery" })
        #expect(!delivery.isRequired)
        #expect(delivery.typeText == "string")

        let status = try #require(rows.first { $0.name == "status" })
        #expect(status.parameters.map(\.name) == ["reason"])
        #expect(status.parameters[0].isRequired)
    }

    @Test func versionDisplayFormat() {
        let info: [String: Any] = [
            "CFBundleName": "Gate425",
            "CFBundleShortVersionString": "1.2.3",
            "CFBundleVersion": "45",
            "GitRevision": "abc1234",
        ]
        // Same string Settings VersionFooter and the menu bar show (shared-ios BuildInfo over HTTPS).
        #expect(AppBuildInfo.displayString(infoDictionary: info)
            == "Gate425 1.2.3 (build 45) · abc1234")
    }

    @Test func registerCommandIsUserScopeAtInstalledApp() {
        #expect(MCPToolsDisplayAdapter.registerCommand
            == "claude mcp add --scope user gate425 -- /Applications/Gate425.app/Contents/MacOS/gate425 mcp")
        #expect(MCPClientPreset.claudeCode.snippet == MCPToolsDisplayAdapter.registerCommand)
    }

    @Test func clientPresetsMatchStitchSnippets() {
        #expect(MCPClientPreset.allCases.map(\.rawValue) == ["claudeCode", "codex", "cursor", "grok", "json"])
        let path = MCPClientPreset.installedBinaryPath
        #expect(path == "/Applications/Gate425.app/Contents/MacOS/gate425")
        #expect(MCPClientPreset.codex.snippet
            == "codex mcp add gate425 -- \(path) mcp")
        #expect(MCPClientPreset.cursor.snippet
            == "\"gate425\": { \"command\": \"\(path)\", \"args\": [\"mcp\"] }")
        #expect(MCPClientPreset.grok.snippet
            == "grok mcp add --scope user gate425 -- \(path) mcp")
        #expect(MCPClientPreset.json.snippet
            == "{ \"mcpServers\": { \"gate425\": { \"command\": \"\(path)\", \"args\": [\"mcp\"] } } }")
        for preset in MCPClientPreset.allCases {
            #expect(preset.snippet.contains("gate425"))
            #expect(!preset.title.isEmpty)
            #expect(!preset.hint.isEmpty)
        }
    }

    @MainActor
    @Test func installedBinaryReadyReflectsExecutableAtPath() throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent(
            "gate425-mcp-binary-\(UUID().uuidString)",
            isDirectory: true
        )
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: dir) }

        let missing = dir.appendingPathComponent("missing-gate425").path
        #expect(!MCPClientPreset.isInstalledBinaryReady(at: missing, fileManager: fm))
        #expect(MCPInstalledBinaryBadge.title(ready: false) == MCPInstalledBinaryBadge.missingTitle)

        let readyPath = dir.appendingPathComponent("gate425").path
        #expect(fm.createFile(atPath: readyPath, contents: Data("#!/bin/sh\n".utf8), attributes: nil))
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: readyPath)
        #expect(MCPClientPreset.isInstalledBinaryReady(at: readyPath, fileManager: fm))
        #expect(MCPInstalledBinaryBadge.title(ready: true) == MCPInstalledBinaryBadge.readyTitle)

        // Non-executable file must not count as ready (invariant: never green when not executable).
        let nonExec = dir.appendingPathComponent("not-exec").path
        #expect(fm.createFile(atPath: nonExec, contents: Data("x".utf8), attributes: nil))
        try fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: nonExec)
        #expect(!MCPClientPreset.isInstalledBinaryReady(at: nonExec, fileManager: fm))

        #expect(MCPInstalledBinaryBadge.title(ready: true) == "MCP binary ready")
        #expect(
            MCPInstalledBinaryBadge.title(ready: false)
                == "Not in /Applications: install Gate425 there first"
        )

        // Injected Bool covers both badge poles without touching /Applications.
        _ = MCPToolsView(tools: [], scrolls: false, isInstalledBinaryReady: true)
        _ = MCPToolsView(tools: [], scrolls: false, isInstalledBinaryReady: false)
        #expect(MCPInstalledBinaryBadge.title(ready: true) == MCPInstalledBinaryBadge.readyTitle)
        #expect(MCPInstalledBinaryBadge.title(ready: false) == MCPInstalledBinaryBadge.missingTitle)
    }

    @Test func mcpToolsMenuUsesSettingsTabTag() {
        #expect(SettingsTab.mcp.rawValue == "mcp")
        #expect(SettingsTab.storageKey == "settings.selectedTab")
    }
}
