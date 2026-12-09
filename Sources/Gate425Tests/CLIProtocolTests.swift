import Foundation
import Testing
@testable import Gate425

@Suite
struct CLIProtocolTests {
    // MARK: - Git credential protocol

    @Test func credentialParsesPathAttributes() {
        let input = GitCredentialProtocol.parse("""
            protocol=https
            host=github.com
            path=acme/gate425

            """)
        #expect(input.protocolName == "https")
        #expect(input.host == "github.com")
        #expect(input.path == "acme/gate425")
        #expect(
            GitCredentialProtocol.resolve(input)
                == .request(
                    owner: "acme",
                    repo: "gate425",
                    reason: "git github.com/acme/gate425"
                )
        )
    }

    @Test func credentialStripsLeadingSlashAndGitSuffix() {
        #expect(GitCredentialProtocol.ownerRepo(fromPath: "/acme/gate425.git")?.owner == "acme")
        #expect(GitCredentialProtocol.ownerRepo(fromPath: "/acme/gate425.git")?.repo == "gate425")
        #expect(GitCredentialProtocol.ownerRepo(fromPath: "acme/gate425/extra/path")?.repo == "gate425")
    }

    @Test func credentialURLFormFillsMissingFields() {
        let input = GitCredentialProtocol.parse("url=https://github.com/acme/gate425.git\n")
        #expect(input.protocolName == "https")
        #expect(input.host == "github.com")
        #expect(input.path == "/acme/gate425.git")
        #expect(
            GitCredentialProtocol.resolve(input)
                == .request(
                    owner: "acme",
                    repo: "gate425",
                    reason: "git github.com/acme/gate425"
                )
        )
    }

    @Test func credentialExplicitAttributesWinOverURL() {
        let input = GitCredentialProtocol.parse("""
            url=https://example.com/other/repo.git
            protocol=https
            host=github.com
            path=acme/gate425

            """)
        #expect(GitCredentialProtocol.resolve(input) == .request(
            owner: "acme",
            repo: "gate425",
            reason: "git github.com/acme/gate425"
        ))
    }

    @Test func credentialMissingPathIsUnsupported() {
        let input = GitCredentialProtocol.parse("protocol=https\nhost=github.com\n")
        #expect(GitCredentialProtocol.resolve(input) == .unsupported)
    }

    @Test func credentialMissingHostIsUnsupported() {
        let input = GitCredentialProtocol.parse("protocol=https\npath=acme/gate425\n")
        #expect(GitCredentialProtocol.resolve(input) == .unsupported)
    }

    @Test func credentialNonGitHubHostIsUnsupported() {
        let input = GitCredentialProtocol.parse("""
            protocol=https
            host=gitlab.com
            path=acme/gate425

            """)
        #expect(GitCredentialProtocol.resolve(input) == .unsupported)
    }

    @Test func credentialNonHTTPSIsUnsupported() {
        let input = GitCredentialProtocol.parse("""
            protocol=http
            host=github.com
            path=acme/gate425

            """)
        #expect(GitCredentialProtocol.resolve(input) == .unsupported)
    }

    @Test func credentialIgnoresUnknownKeys() {
        let input = GitCredentialProtocol.parse("""
            protocol=https
            host=github.com
            path=o/r
            username=ignored
            capability[]=authtype

            """)
        #expect(GitCredentialProtocol.resolve(input) == .request(
            owner: "o",
            repo: "r",
            reason: "git github.com/o/r"
        ))
    }

    @Test func credentialSuccessOutputIsExact() {
        #expect(GitCredentialProtocol.successOutput(token: "ghs_x") == "username=x-access-token\npassword=ghs_x\n")
    }

    // MARK: - github-token argv

    @Test func githubTokenParsesRepoPermissionTTLAndReason() throws {
        let invocation = try GitHubTokenArguments.parseCLI([
            "--repo", "acme/gate425",
            "--permission", "contents=write",
            "--permission", "metadata=read",
            "--ttl-hours", "4",
            "--reason", "push a fix",
        ])
        #expect(invocation.owner == "acme")
        #expect(invocation.repo == "gate425")
        #expect(invocation.permissions == ["contents": "write", "metadata": "read"])
        #expect(invocation.ttlHours == 4)
        #expect(invocation.reason == "push a fix")
        let request = GitHubTokenArguments.makeRequest(invocation)
        #expect(request.op == AgentOp.githubToken)
        #expect(request.reason == "push a fix")
        #expect(request.args?["owner"] == .string("acme"))
        #expect(request.args?["repo"] == .string("gate425"))
        #expect(request.args?["ttl_hours"] == .number(4))
    }

    @Test func githubTokenParsesOwnerWide() throws {
        let invocation = try GitHubTokenArguments.parseCLI([
            "--owner", "acme",
            "--reason", "list repos",
        ])
        #expect(invocation.repo == nil)
        #expect(GitHubTokenArguments.makeRequest(invocation).args?["repo"] == nil)
    }

    @Test func githubTokenRejectsMissingReason() {
        #expect(throws: GitHubTokenUsageError.self) {
            try GitHubTokenArguments.parseCLI(["--repo", "o/r"])
        }
    }

    @Test func githubTokenRejectsBothRepoAndOwner() {
        #expect(throws: GitHubTokenUsageError.self) {
            try GitHubTokenArguments.parseCLI([
                "--repo", "o/r",
                "--owner", "o",
                "--reason", "x",
            ])
        }
    }

    @Test func githubTokenRejectsBadRepoShape() {
        #expect(throws: GitHubTokenUsageError.self) {
            try GitHubTokenArguments.parseCLI(["--repo", "only-owner", "--reason", "x"])
        }
    }

    @Test func githubTokenExtractsTokenFromResult() {
        #expect(
            GitHubTokenArguments.token(from: .object(["token": .string("ghs_abc")])) == "ghs_abc"
        )
        #expect(GitHubTokenArguments.token(from: .object(["token": .string("")])) == nil)
        #expect(GitHubTokenArguments.token(from: .null) == nil)
    }

    // MARK: - MCP

    @Test func mcpInitializeReportsServerInfo() throws {
        let server = Self.server { _, _ in .null }
        let response = try Self.json(server.handle(
            #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"test","version":"1"}}}"#
        ))
        let result = try #require(response["result"] as? [String: Any])
        #expect(result["protocolVersion"] as? String == "2025-03-26")
        let info = try #require(result["serverInfo"] as? [String: Any])
        #expect(info["name"] as? String == "gate425")
        #expect(info["version"] as? String == "gate425 0.0.0 (1) · test")
        let instructions = try #require(result["instructions"] as? String)
        #expect(instructions.hasPrefix("Pass delivery=file"))
        #expect(instructions.contains("Call catalog first"))
    }

    @Test func mcpInitializeAdvertisesListChangedAndStaleHint() throws {
        let response = try Self.json(Self.server { _, _ in .null }.handle(
            #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"test","version":"1"}}}"#
        ))
        let result = try #require(response["result"] as? [String: Any])
        let capabilities = try #require(result["capabilities"] as? [String: Any])
        let tools = try #require(capabilities["tools"] as? [String: Any])
        #expect(tools["listChanged"] as? Bool == true)
        let instructions = try #require(result["instructions"] as? String)
        #expect(instructions.contains("tool list is stale"))
        #expect(instructions.contains("differs from mcp"))
        #expect(instructions.contains("reconnect the gate425 MCP server"))
    }

    @Test func mcpCatalogDescriptionNamesServerBuild() throws {
        let server = Gate425MCPServer(
            versionLine: "gate425 0.1.0 (42) · deadbeef",
            serverInfo: ["version": "0.1.0", "build": "42", "commit": "deadbeef"]
        ) { _, _ in .null }
        let response = try Self.json(server.handle(
            #"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#
        ))
        let tools = try #require((response["result"] as? [String: Any])?["tools"] as? [[String: Any]])
        let catalog = try #require(tools.first { ($0["name"] as? String) == "catalog" })
        let description = try #require(catalog["description"] as? String)
        #expect(description.hasSuffix(" Server build: gate425 0.1.0 (42)."))
    }

    @Test func mcpCatalogAndStatusMergeServerFields() throws {
        let serverInfo = ["version": "0.1.0", "build": "42", "commit": "deadbeef"]
        let server = Gate425MCPServer(
            versionLine: "gate425 0.1.0 (42) · deadbeef",
            serverInfo: serverInfo
        ) { request, _ in
            switch request.op {
            case AgentOp.catalog:
                return .object([
                    "client": .string("claude"),
                    "ttl_hours": .object([:]),
                    "elevation_ttl_hours": .number(1),
                    "normal": .object([:]),
                    "elevated_when": .array([]),
                    "apps": .array([]),
                ])
            case AgentOp.status:
                return GrantSummary.statusJSON([])
            default:
                return .null
            }
        }
        let catalogResponse = try Self.json(server.handle(
            #"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"catalog","arguments":{"reason":"discover"}}}"#
        ))
        let catalogText = try #require(
            ((catalogResponse["result"] as? [String: Any])?["content"] as? [[String: Any]])?.first?["text"] as? String
        )
        let catalogJSON = try #require(
            JSONSerialization.jsonObject(with: Data(catalogText.utf8)) as? [String: Any]
        )
        let catalogServer = try #require(catalogJSON["server"] as? [String: Any])
        #expect(catalogServer["version"] as? String == "0.1.0")
        #expect(catalogServer["build"] as? String == "42")
        #expect(catalogServer["commit"] as? String == "deadbeef")
        let catalogMCP = try #require(catalogJSON["mcp"] as? [String: Any])
        #expect(catalogMCP["version"] as? String == "0.1.0")
        #expect(catalogMCP["build"] as? String == "42")
        #expect(catalogMCP["commit"] as? String == "deadbeef")

        let statusResponse = try Self.json(server.handle(
            #"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"status","arguments":{"reason":"check"}}}"#
        ))
        let statusText = try #require(
            ((statusResponse["result"] as? [String: Any])?["content"] as? [[String: Any]])?.first?["text"] as? String
        )
        let statusJSON = try #require(
            JSONSerialization.jsonObject(with: Data(statusText.utf8)) as? [String: Any]
        )
        let statusServer = try #require(statusJSON["server"] as? [String: Any])
        #expect(statusServer["version"] as? String == "0.1.0")
        #expect(statusServer["build"] as? String == "42")
        #expect(statusServer["commit"] as? String == "deadbeef")
        let statusMCP = try #require(statusJSON["mcp"] as? [String: Any])
        #expect(statusMCP["version"] as? String == "0.1.0")
        #expect(statusMCP["build"] as? String == "42")
        #expect(statusMCP["commit"] as? String == "deadbeef")
    }

    @Test func mcpPreservesBrokerServerAndAddsMCPFields() {
        let brokerServer: AgentJSON = .object([
            "version": .string("9.9.9"),
            "build": .string("999"),
            "commit": .string("gatec0de"),
        ])
        let merged = Gate425MCPServer.mergingServerInfo(
            ["version": "0.1.0", "build": "42", "commit": "deadbeef"],
            into: .object([
                "client": .string("claude"),
                "server": brokerServer,
            ])
        )
        guard case .object(let object) = merged,
              case .object(let server)? = object["server"],
              case .object(let mcp)? = object["mcp"]
        else {
            Issue.record("expected object with server and mcp")
            return
        }
        #expect(server["version"] == .string("9.9.9"))
        #expect(server["build"] == .string("999"))
        #expect(server["commit"] == .string("gatec0de"))
        #expect(mcp["version"] == .string("0.1.0"))
        #expect(mcp["build"] == .string("42"))
        #expect(mcp["commit"] == .string("deadbeef"))
    }

    @Test func mcpServerFieldsOmitUnknownKeys() {
        let partial = ["version": "1.0.0"]
        let merged = Gate425MCPServer.mergingServerInfo(
            partial,
            into: .object(["client": .string("claude")])
        )
        guard case .object(let object) = merged,
              case .object(let server)? = object["server"],
              case .object(let mcp)? = object["mcp"]
        else {
            Issue.record("expected object with server and mcp")
            return
        }
        #expect(server["version"] == .string("1.0.0"))
        #expect(server["build"] == nil)
        #expect(server["commit"] == nil)
        #expect(mcp["version"] == .string("1.0.0"))
        #expect(mcp["build"] == nil)
        #expect(mcp["commit"] == nil)
    }

    @Test func mcpResumeEmitsListChangedBeforePendingLine() throws {
        let server = Self.server { _, _ in .null }
        let pending = #"{"jsonrpc":"2.0","id":99,"method":"ping"}"#
        let lines = server.responsesAfterResume(clientName: "claude 1.0", line: pending)
        #expect(lines.count == 2)
        #expect(lines[0] == Gate425MCP.toolsListChangedNotification)
        let ping = try Self.json(lines[1])
        #expect(ping["id"] as? Int == 99)
        #expect(server.session.clientName == "claude 1.0")
        let notification = try Self.json(lines[0])
        #expect(notification["method"] as? String == "notifications/tools/list_changed")
        #expect(notification["id"] == nil)
    }

    @Test func mcpToolsListNamesCatalogGithubTokenAndStatus() throws {
        let response = try Self.json(Self.server { _, _ in .null }.handle(
            #"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#
        ))
        let tools = try #require((response["result"] as? [String: Any])?["tools"] as? [[String: Any]])
        let names = Set(tools.compactMap { $0["name"] as? String })
        // Expected set was stale after added `repositories`.
        #expect(names == [
            "aws_credential", "catalog", "github_token", "infisical_token", "kubernetes_token", "kv_env",
            "repositories", "status", "wallet_address", "wallet_send",
        ])
        let infisical = try #require(tools.first { ($0["name"] as? String) == "infisical_token" })
        let infisicalSchema = try #require(infisical["inputSchema"] as? [String: Any])
        #expect(infisicalSchema["required"] as? [String] == ["reason"])
        let properties = try #require(infisicalSchema["properties"] as? [String: Any])
        #expect(Set(properties.keys) == ["identity", "ttl_hours", "delivery", "reason"])
        let kubernetes = try #require(tools.first { ($0["name"] as? String) == "kubernetes_token" })
        let kubernetesSchema = try #require(kubernetes["inputSchema"] as? [String: Any])
        #expect(kubernetesSchema["required"] as? [String] == ["reason"])
        let kubernetesProperties = try #require(kubernetesSchema["properties"] as? [String: Any])
        #expect(Set(kubernetesProperties.keys) == ["cluster", "ttl_hours", "expiration_seconds", "delivery", "reason"])
        let catalog = try #require(tools.first { ($0["name"] as? String) == "catalog" })
        let schema = try #require(catalog["inputSchema"] as? [String: Any])
        let required = try #require(schema["required"] as? [String])
        #expect(required == ["reason"])
    }

    @Test func mcpToolsCallCatalogUsesConnectTimeout() throws {
        var seenTimeout: Duration?
        var seenRequest: AgentRequest?
        let server = Self.server { request, timeout in
            seenRequest = request
            seenTimeout = timeout
            return .object([
                "client": .string("claude"),
                "ttl_hours": .object([:]),
                "elevation_ttl_hours": .number(1),
                "normal": .object([:]),
                "elevated_when": .array([]),
                "apps": .array([]),
            ])
        }
        _ = server.handle(
            #"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"catalog","arguments":{"reason":"discover"}}}"#
        )
        #expect(seenTimeout == AgentClientTimeout.connect)
        #expect(seenRequest?.op == AgentOp.catalog)
        #expect(seenRequest?.reason == "discover")
    }

    @Test func mcpToolsCallGithubTokenUsesOperationTimeoutAndReturnsText() throws {
        var seenTimeout: Duration?
        var seenRequest: AgentRequest?
        let server = Self.server { request, timeout in
            seenRequest = request
            seenTimeout = timeout
            return .object([
                "token": .string("ghs_ok"),
                "expires_at": .string("2099-01-01T00:00:00Z"),
                "repositories": .array([.string("gate425")]),
                "permissions": .object(["contents": .string("write")]),
                "grant_expires_at": .string("2099-01-01T04:00:00Z"),
            ])
        }
        let response = try Self.json(server.handle(
            #"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"github_token","arguments":{"owner":"acme","repo":"gate425","permissions":{"contents":"read"},"reason":"clone"}}}"#
        ))
        #expect(seenTimeout == AgentClientTimeout.operation)
        #expect(seenRequest?.op == AgentOp.githubToken)
        #expect(seenRequest?.args?["owner"] == .string("acme"))
        #expect(seenRequest?.args?["repo"] == .string("gate425"))
        #expect(seenRequest?.args?["permissions"] == .object(["contents": .string("read")]))
        #expect(seenRequest?.reason == "clone")
        let result = try #require(response["result"] as? [String: Any])
        #expect(result["isError"] as? Bool == false)
        let content = try #require(result["content"] as? [[String: Any]])
        let text = try #require(content.first?["text"] as? String)
        #expect(text.contains("ghs_ok"))
    }

    @Test func mcpGithubTokenWithoutPermissionsIsPermissionsRequiredAndSkipsChannel() throws {
        var channelCalls = 0
        let server = Self.server { _, _ in
            channelCalls += 1
            return .null
        }
        let response = try Self.json(server.handle(
            #"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"github_token","arguments":{"owner":"o","reason":"r"}}}"#
        ))
        #expect(channelCalls == 0)
        #expect(response["error"] == nil)
        let result = try #require(response["result"] as? [String: Any])
        #expect(result["isError"] as? Bool == true)
        let text = try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
        #expect(text.contains("permissions_required"))
        #expect(text.contains("catalog"))
        #expect(text.contains("contents"))
        #expect(text.contains("read"))
        #expect(text.contains("preset"))
    }

    @Test func mcpGithubTokenEmptyPermissionsIsPermissionsRequiredAndSkipsChannel() throws {
        var channelCalls = 0
        let server = Self.server { _, _ in
            channelCalls += 1
            return .null
        }
        let response = try Self.json(server.handle(
            #"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"github_token","arguments":{"owner":"o","permissions":{},"reason":"r"}}}"#
        ))
        #expect(channelCalls == 0)
        let result = try #require(response["result"] as? [String: Any])
        #expect(result["isError"] as? Bool == true)
        let text = try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
        #expect(text.contains("permissions_required"))
    }

    @Test func mcpGithubTokenPresetReadRepoExpands() throws {
        let request = try GitHubTokenArguments.makeRequest(fromMCP: [
            "owner": .string("globex"),
            "preset": .string("read_repo"),
            "reason": .string("clone"),
        ])
        #expect(request.args?["permissions"] == .object(["contents": .string("read")]))
    }

    @Test func mcpGithubTokenPresetOpenPRExpands() throws {
        let request = try GitHubTokenArguments.makeRequest(fromMCP: [
            "owner": .string("globex"),
            "preset": .string("open_pr"),
            "reason": .string("pr"),
        ])
        #expect(request.args?["permissions"] == .object([
            "contents": .string("write"),
            "pull_requests": .string("write"),
        ]))
    }

    @Test func mcpGithubTokenPresetManageIssuesExpands() throws {
        let request = try GitHubTokenArguments.makeRequest(fromMCP: [
            "owner": .string("globex"),
            "preset": .string("manage_issues"),
            "reason": .string("issues"),
        ])
        #expect(request.args?["permissions"] == .object(["issues": .string("write")]))
    }

    @Test func mcpGithubTokenExplicitPermissionsReplacePreset() throws {
        let request = try GitHubTokenArguments.makeRequest(fromMCP: [
            "owner": .string("globex"),
            "preset": .string("open_pr"),
            "permissions": .object(["issues": .string("read")]),
            "reason": .string("explicit wins"),
        ])
        #expect(request.args?["permissions"] == .object(["issues": .string("read")]))
    }

    @Test func mcpGithubTokenPresetAlonePassesPermissionsRequired() throws {
        var channelCalls = 0
        var seen: AgentRequest?
        let server = Self.server { request, _ in
            channelCalls += 1
            seen = request
            return .object(["token": .string("ghs_ok")])
        }
        let response = try Self.json(server.handle(
            #"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"github_token","arguments":{"owner":"o","preset":"read_repo","reason":"r"}}}"#
        ))
        #expect(channelCalls == 1)
        #expect(seen?.args?["permissions"] == .object(["contents": .string("read")]))
        let result = try #require(response["result"] as? [String: Any])
        #expect(result["isError"] as? Bool == false)
    }

    @Test func mcpGithubTokenUnknownPresetIsBadRequest() throws {
        var channelCalls = 0
        let server = Self.server { _, _ in
            channelCalls += 1
            return .null
        }
        let response = try Self.json(server.handle(
            #"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"github_token","arguments":{"owner":"o","preset":"deploy","reason":"r"}}}"#
        ))
        #expect(channelCalls == 0)
        let result = try #require(response["result"] as? [String: Any])
        #expect(result["isError"] as? Bool == true)
        let text = try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
        #expect(text.contains("bad_request"))
        #expect(text.contains("read_repo"))
        #expect(text.contains("open_pr"))
        #expect(text.contains("manage_issues"))
    }

    @Test func mcpGithubTokenBuildsRequestWithPermissions() throws {
        let request = try GitHubTokenArguments.makeRequest(fromMCP: [
            "owner": .string("acme"),
            "repo": .string("gate425"),
            "permissions": .object(["contents": .string("read")]),
            "reason": .string("clone"),
        ])
        #expect(request.op == AgentOp.githubToken)
        #expect(request.args?["permissions"] == .object(["contents": .string("read")]))
        #expect(request.args?["repo"] == .string("gate425"))
    }

    @Test func mcpGithubTokenReposReachWireArgs() throws {
        let request = try GitHubTokenArguments.makeRequest(fromMCP: [
            "owner": .string("globex"),
            "repos": .array([.string("alpha"), .string("beta")]),
            "permissions": .object(["contents": .string("read")]),
            "reason": .string("two repos"),
        ])
        #expect(request.args?["repos"] == .array([.string("alpha"), .string("beta")]))
        #expect(request.args?["repo"] == nil)
    }

    @Test func mcpGithubTokenAppReachesWireArgs() throws {
        let byID = try GitHubTokenArguments.makeRequest(fromMCP: [
            "owner": .string("globex"),
            "permissions": .object(["contents": .string("read")]),
            "app": .string("12345"),
            "reason": .string("pick app"),
        ])
        #expect(byID.args?["app"] == .string("12345"))
        let byAlias = try GitHubTokenArguments.makeRequest(fromMCP: [
            "owner": .string("globex"),
            "permissions": .object(["contents": .string("read")]),
            "app": .string("work"),
            "reason": .string("pick alias"),
        ])
        #expect(byAlias.args?["app"] == .string("work"))
    }

    @Test func mcpToolsListDocumentsAppAndRicherStatus() throws {
        let response = try Self.json(Self.server { _, _ in .null }.handle(
            #"{"jsonrpc":"2.0","id":13,"method":"tools/list"}"#
        ))
        let tools = try #require((response["result"] as? [String: Any])?["tools"] as? [[String: Any]])
        let token = try #require(tools.first { ($0["name"] as? String) == "github_token" })
        let tokenSchema = try #require(token["inputSchema"] as? [String: Any])
        let tokenProps = try #require(tokenSchema["properties"] as? [String: Any])
        #expect(tokenProps["app"] != nil)
        let tokenDescription = try #require(token["description"] as? String)
        #expect(tokenDescription.contains("app"))
        #expect(tokenDescription.contains("catalog"))
        let status = try #require(tools.first { ($0["name"] as? String) == "status" })
        let statusDescription = try #require(status["description"] as? String)
        #expect(statusDescription.contains("grant_id"))
        #expect(statusDescription.contains("grant_expires_at"))
        #expect(statusDescription.contains("served_without_prompt"))
        #expect(statusDescription.contains("Never returns tokens"))
    }

    @Test func mcpGithubTokenRepoAndReposIsBadRequest() {
        #expect(throws: AgentCallError.self) {
            try GitHubTokenArguments.makeRequest(fromMCP: [
                "owner": .string("globex"),
                "repo": .string("a"),
                "repos": .array([.string("b")]),
                "permissions": .object(["contents": .string("read")]),
                "reason": .string("x"),
            ])
        }
    }

    @Test func mcpGithubTokenElevenReposIsBadRequest() {
        let names = (0..<11).map { AgentJSON.string("r\($0)") }
        #expect(throws: AgentCallError.self) {
            try GitHubTokenArguments.makeRequest(fromMCP: [
                "owner": .string("globex"),
                "repos": .array(names),
                "permissions": .object(["contents": .string("read")]),
                "reason": .string("x"),
            ])
        }
    }

    @Test func cliGithubTokenWithoutPermissionsStillBuildsRequest() throws {
        let invocation = try GitHubTokenArguments.parseCLI([
            "--owner", "acme",
            "--reason", "list repos",
        ])
        #expect(invocation.permissions.isEmpty)
        let request = GitHubTokenArguments.makeRequest(invocation)
        #expect(request.args?["permissions"] == nil)
        #expect(request.args?["owner"] == .string("acme"))
    }

    @Test func mcpToolsListDocumentsPresetsOnGithubToken() throws {
        let response = try Self.json(Self.server { _, _ in .null }.handle(
            #"{"jsonrpc":"2.0","id":12,"method":"tools/list"}"#
        ))
        let tools = try #require((response["result"] as? [String: Any])?["tools"] as? [[String: Any]])
        let token = try #require(tools.first { ($0["name"] as? String) == "github_token" })
        let schema = try #require(token["inputSchema"] as? [String: Any])
        let required = try #require(schema["required"] as? [String])
        #expect(Set(required) == Set(["reason", "owner"]))
        let props = try #require(schema["properties"] as? [String: Any])
        #expect(props["preset"] != nil)
        let description = try #require(token["description"] as? String)
        #expect(description.contains("permissions_required"))
        #expect(description.contains("read_repo"))
        #expect(description.contains("open_pr"))
        #expect(description.contains("manage_issues"))
        #expect(description.contains("elevation"))
        #expect(description.contains("normal"))
        #expect(!description.contains("Absent permissions means"))
        #expect(!description.contains("this client's rules"))
    }

    @Test func mcpInitializeDocumentsPresets() throws {
        let response = try Self.json(Self.server { _, _ in .null }.handle(
            #"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#
        ))
        let result = try #require(response["result"] as? [String: Any])
        let instructions = try #require(result["instructions"] as? String)
        #expect(instructions.contains("read_repo"))
        #expect(instructions.contains("open_pr"))
        #expect(instructions.contains("manage_issues"))
        #expect(instructions.contains("elevated_when"))
        #expect(instructions.contains("normal"))
        #expect(!instructions.contains("policy rules for this client"))
    }

    @Test func mcpToolsCallStatusUsesConnectTimeout() throws {
        var seenTimeout: Duration?
        let server = Self.server { _, timeout in
            seenTimeout = timeout
            return GrantSummary.statusJSON([])
        }
        _ = server.handle(
            #"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"status","arguments":{"reason":"check"}}}"#
        )
        #expect(seenTimeout == AgentClientTimeout.connect)
    }

    @Test func mcpToolsCallChannelErrorIsToolErrorNotTransportError() throws {
        let server = Self.server { _, _ in
            throw AgentCallError(AgentWireError(code: .notConfigured, message: "No GitHub App key has been imported."))
        }
        let response = try Self.json(server.handle(
            #"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"github_token","arguments":{"owner":"o","permissions":{"contents":"read"},"reason":"r"}}}"#
        ))
        #expect(response["error"] == nil)
        let result = try #require(response["result"] as? [String: Any])
        #expect(result["isError"] as? Bool == true)
        let text = try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
        #expect(text.contains("not_configured"))
        #expect(text.contains("No GitHub App key has been imported."))
    }

    @Test func mcpMalformedJSONIsParseError() throws {
        let response = try Self.json(Self.server { _, _ in .null }.handle("{not-json"))
        let error = try #require(response["error"] as? [String: Any])
        #expect(error["code"] as? Int == Gate425MCP.parseError)
    }

    @Test func mcpUnknownMethodIsMethodNotFound() throws {
        let response = try Self.json(Self.server { _, _ in .null }.handle(
            #"{"jsonrpc":"2.0","id":9,"method":"nope"}"#
        ))
        let error = try #require(response["error"] as? [String: Any])
        #expect(error["code"] as? Int == Gate425MCP.methodNotFound)
    }

    @Test func mcpNotificationIsIgnored() {
        let reply = Self.server { _, _ in .null }.handle(
            #"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
        )
        #expect(reply == nil)
    }

    @Test func mcpInfisicalTokenRejectsUnknownArguments() throws {
        var channelCalls = 0
        let server = Self.server { _, _ in
            channelCalls += 1
            return .null
        }
        let response = try Self.json(server.handle(
            #"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"infisical_token","arguments":{"reason":"read","owner":"globex"}}}"#
        ))
        #expect(channelCalls == 0)
        let error = try #require(response["error"] as? [String: Any])
        #expect(error["code"] as? Int == Gate425MCP.invalidParams)
        #expect((error["message"] as? String)?.contains("identity") == true)
    }

    @Test func mcpInfisicalTokenFileDeliveryWritesOnlyTheTokenFile() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("gate425-infisical-mcp-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let token = "st.FIXEDFAKEINFISICALTOKENABCDEF"
        var seen: AgentRequest?
        let server = Gate425MCPServer(
            versionLine: "gate425 0.0.0 (1) · test",
            tokenFiles: MCPTokenFileDelivery(root: root),
            call: { request, timeout in
                seen = request
                #expect(timeout == AgentClientTimeout.operation)
                return .object([
                    "token": .string(token),
                    "expires_at": .string("2100-01-01T00:00:00Z"),
                    "grant_expires_at": .string("2100-01-01T04:00:00Z"),
                    "identity": .object([
                        "id": .string("11111111-2222-3333-4444-555555555555"),
                        "display_name": .string("prod"),
                    ]),
                    "host": .string("app.infisical.com"),
                ])
            }
        )
        let response = try Self.json(server.handle(
            #"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"infisical_token","arguments":{"identity":" prod ","ttl_hours":2,"reason":"read secrets","delivery":"file"}}}"#
        ))
        #expect(seen?.op == AgentOp.infisicalToken)
        #expect(seen?.reason == "read secrets")
        #expect(seen?.args?["identity"] == .string("prod"))
        #expect(seen?.args?["ttl_hours"] == .number(2))
        #expect(seen?.args?["delivery"] == nil)
        let result = try #require(response["result"] as? [String: Any])
        #expect(result["isError"] as? Bool == false)
        let text = try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
        #expect(!text.contains(token))
        #expect(!MCPTokenFileDelivery.replyContainsTokenMaterial(text, token: token))
        #expect(text.contains("token_file"))
        #expect(!text.contains("git_config_file"))
        #expect(!text.contains("curl_header_file"))
        let names = try FileManager.default.contentsOfDirectory(atPath: root.path)
        #expect(names.count == 1)
        #expect(names[0].hasSuffix(".token"))
        #expect(!names[0].hasSuffix(".gitconfig"))
        #expect(!names[0].hasSuffix(".curl"))
    }

    @Test func mcpKubernetesTokenFileDeliveryWritesKubeconfig() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("gate425-k8s-mcp-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        // No "kubernetes" substring: replyContainsTokenMaterial scans 8-char windows against the path.
        let token = "eyJfake.k8s.sa.FIXEDTOKENABCDEFGH12"
        let caData = Data(KubernetesFixtures.caPEM.utf8).base64EncodedString()
        var seen: AgentRequest?
        let server = Gate425MCPServer(
            versionLine: "gate425 0.0.0 (1) · test",
            tokenFiles: MCPTokenFileDelivery(root: root),
            call: { request, timeout in
                seen = request
                #expect(timeout == AgentClientTimeout.operation)
                return .object([
                    "token": .string(token),
                    "server": .string("https://k8s.example:6443"),
                    "ca_data": .string(caData),
                    "context": .string("prod"),
                    "expires_at": .string("2100-01-01T00:00:00Z"),
                    "grant_expires_at": .string("2100-01-01T04:00:00Z"),
                    "cluster": .object([
                        "id": .string("22222222-3333-4444-5555-666666666666"),
                        "alias": .string("prod"),
                    ]),
                ])
            }
        )
        let response = try Self.json(server.handle(
            #"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"kubernetes_token","arguments":{"cluster":" prod ","ttl_hours":2,"expiration_seconds":600,"reason":"run agents","delivery":"file"}}}"#
        ))
        #expect(seen?.op == AgentOp.kubernetesToken)
        #expect(seen?.reason == "run agents")
        #expect(seen?.args?["cluster"] == .string("prod"))
        #expect(seen?.args?["ttl_hours"] == .number(2))
        #expect(seen?.args?["expiration_seconds"] == .number(600))
        #expect(seen?.args?["delivery"] == nil)
        let result = try #require(response["result"] as? [String: Any])
        #expect(result["isError"] as? Bool == false)
        let text = try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
        #expect(!text.contains(token))
        #expect(!MCPTokenFileDelivery.replyContainsTokenMaterial(text, token: token))
        #expect(text.contains("kubeconfig_file"))
        #expect(text.contains("usage"))
        #expect(!text.contains("\"token\""))
        let names = try FileManager.default.contentsOfDirectory(atPath: root.path)
        #expect(names.count == 1)
        #expect(names[0].hasSuffix(".kubeconfig"))
    }

    @Test func mcpMissingReasonIsInvalidParams() throws {
        let response = try Self.json(Self.server { _, _ in .null }.handle(
            #"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"github_token","arguments":{"owner":"o"}}}"#
        ))
        let error = try #require(response["error"] as? [String: Any])
        #expect(error["code"] as? Int == Gate425MCP.invalidParams)
    }

    private static func server(
        _ call: @escaping (AgentRequest, Duration) throws -> AgentJSON
    ) -> Gate425MCPServer {
        Gate425MCPServer(versionLine: "gate425 0.0.0 (1) · test", call: call)
    }

    private static func json(_ line: String?) throws -> [String: Any] {
        let text = try #require(line)
        let object = try JSONSerialization.jsonObject(with: Data(text.utf8))
        return try #require(object as? [String: Any])
    }
}
