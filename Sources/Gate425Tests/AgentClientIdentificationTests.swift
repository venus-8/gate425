import Darwin
import Foundation
import Testing
@testable import Gate425

/// Which AI client a `gate425` connection is attributed to, on synthetic process chains
/// No wire data decides identity. MCP `clientInfo` cases are omitted: gate425
/// has no PsumoMCP / PsumoChannel layer yet.
struct AgentClientIdentificationTests {

    // MARK: - Fake process table

    private struct FakeInspector: AgentProcessInspecting {
        var records: [pid_t: AgentProcessRecord] = [:]
        func record(for pid: pid_t) -> AgentProcessRecord? { records[pid] }
    }

    private static let cliPath = "/Applications/Gate425.app/Contents/MacOS/gate425"

    private func process(
        _ pid: pid_t, parent: pid_t, start: UInt64, path: String?, argv: [String]? = nil
    ) -> AgentProcessRecord {
        AgentProcessRecord(
            pid: pid, parentPID: parent, startTime: start, executablePath: path,
            arguments: argv ?? path.map { [$0] }
        )
    }

    /// `chain[0]` is `gate425`; each next one is the previous one's parent; the last one's parent
    /// is launchd. Start times decrease up the chain, as real ones do.
    private func inspector(_ chain: [(path: String?, argv: [String]?)], firstPID: pid_t = 500) -> FakeInspector {
        var table = FakeInspector()
        for (index, link) in chain.enumerated() {
            let pid = firstPID - pid_t(index)
            let parent: pid_t = index == chain.count - 1 ? 1 : pid - 1
            table.records[pid] = process(pid, parent: parent, start: UInt64(10_000 - index * 10), path: link.path, argv: link.argv)
        }
        return table
    }

    private func identify(_ chain: [(path: String?, argv: [String]?)], firstPID: pid_t = 500) -> AgentClientIdentity {
        AgentClientClassifier.identify(peerPID: firstPID, inspector: inspector(chain, firstPID: firstPID))
    }

    private let claudePath = "/Users/someone/.local/share/claude/versions/2.1.301"
    private let claudeKey = "agent:/Users/someone/.local/share/claude/versions/*"
    private let grokOne = "/Users/someone/.grok/downloads/grok-1.0.77-macos-aarch64"
    private let grokTwo = "/Users/someone/.grok/downloads/grok-1.0.78-macos-aarch64"
    private let grokKey = "agent:/Users/someone/.grok/downloads/grok"
    private let cursorPlugin = "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Plugin).app/Contents/MacOS/Cursor Helper (Plugin)"
    private let cursorHelper = "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper"
    private let terminalApp = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"
    private let xcodePython = "/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python"
    private let cursorAgentNode = "/Users/someone/.local/share/cursor-agent/versions/2026.11.05-86047df/node"

    // MARK: - Hosts

    @Test func aPlainExecutableIsKeyedByItsPathAndNamedByArgv0() {
        let justPath = "/Users/someone/.local/share/just/versions/1.40.0"
        let viaShell = identify([
            (Self.cliPath, nil),
            ("/bin/zsh", ["/bin/zsh", "-c", "gate425 status"]),
            (justPath, ["/Users/someone/.local/bin/just", "--list"]),
        ])
        #expect(viaShell.kind == .executable)
        #expect(viaShell.key == "executable:/Users/someone/.local/share/just/versions/*")
        #expect(viaShell.displayName == "just")
        #expect(viaShell.detail == justPath)

        let direct = identify([(Self.cliPath, nil), (justPath, ["/Users/someone/.local/bin/just"])], firstPID: 900)
        #expect(direct == viaShell)
    }

    @Test func aNativeAgentCLIIsKeyedAsAnAgentAndNamedByTheProduct() {
        let viaShell = identify([
            (Self.cliPath, nil),
            ("/bin/zsh", ["/bin/zsh", "-c", "gate425 status"]),
            (claudePath, ["/Users/someone/.local/bin/claude", "--resume"]),
        ])
        #expect(viaShell.kind == .agentCLI)
        #expect(viaShell.key == claudeKey)
        #expect(viaShell.displayName == "Claude Code")
        #expect(viaShell.detail == claudePath)
        let direct = identify([(Self.cliPath, nil), (claudePath, ["/Users/someone/.local/bin/claude"])], firstPID: 900)
        #expect(direct == viaShell)

        let codex = identify([(Self.cliPath, nil), ("/opt/homebrew/bin/codex", nil)])
        #expect(codex.key == "agent:/opt/homebrew/bin/codex")
        #expect(codex.displayName == "Codex")
    }

    @Test func aClaudeOrchestratorsGrokWorkerSharesClaudesKey() {
        let worker = identify([
            (Self.cliPath, nil),
            ("/bin/zsh", ["/bin/zsh", "-c", "gate425 status"]),
            (grokOne, ["grok"]),
            (claudePath, ["/Users/someone/.local/bin/claude"]),
        ])
        #expect(worker.key == claudeKey)
        #expect(worker.kind == .agentCLI)
        #expect(worker.displayName == "Claude Code")
    }

    @Test func aToolRunThroughUvUnderClaudeIsClaude() {
        let viaUv = identify([
            (Self.cliPath, nil),
            ("/opt/homebrew/bin/python3", ["python3", "/tmp/tool.py"]),
            ("/opt/homebrew/Cellar/uv/0.9.1/bin/uv", ["uv", "run", "tool.py"]),
            ("/bin/zsh", nil),
            (claudePath, ["/Users/someone/.local/bin/claude"]),
        ])
        #expect(viaUv.key == claudeKey)
        #expect(!viaUv.key.contains("uv"))
    }

    @Test func npmClaudeCodeUnderCursorsTerminalIsClaudeNotCursor() {
        let cliJS = "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js"
        let byScript = identify([
            (Self.cliPath, nil),
            ("/bin/zsh", nil),
            ("/opt/homebrew/bin/node", ["node", cliJS]),
            ("/bin/zsh", nil),
            (cursorHelper, nil),
        ])
        #expect(byScript.kind == .agentCLI)
        #expect(byScript.key == "agent:/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli")
        #expect(byScript.displayName == "Claude Code")
        #expect(byScript.detail == "/opt/homebrew/bin/node \(cliJS)")

        let byBin = identify([
            (Self.cliPath, nil),
            ("/bin/zsh", nil),
            ("/opt/homebrew/bin/node", ["node", "/opt/homebrew/bin/claude"]),
            ("/bin/zsh", nil),
            (cursorHelper, nil),
        ], firstPID: 700)
        #expect(byBin.kind == .agentCLI)
        #expect(byBin.key == "agent:/opt/homebrew/bin/claude")
        #expect(byBin.displayName == "Claude Code")

        for identity in [byScript, byBin] {
            #expect(identity.key != "app:/Applications/Cursor.app")
            #expect(identity.key.hasPrefix("agent:"))
        }
    }

    @Test func aPythonScriptInCursorsTerminalWithNoAgentCLIIsCursor() {
        let identity = identify([
            (Self.cliPath, nil),
            ("/opt/homebrew/bin/python3", ["python3", "/tmp/tool.py"]),
            ("/bin/zsh", nil),
            (cursorHelper, nil),
        ])
        #expect(identity.key == "app:/Applications/Cursor.app")
        #expect(identity.kind == .application)
    }

    @Test func twoGrokVersionsAreOneKeyAndKeepTheirRealPaths() {
        let one = identify([(Self.cliPath, nil), ("/bin/zsh", nil), (grokOne, ["grok"])])
        let two = identify([(Self.cliPath, nil), ("/bin/zsh", nil), (grokTwo, ["grok"])], firstPID: 700)
        #expect(one.key == grokKey)
        #expect(two.key == grokKey)
        #expect(one.displayName == "Grok")
        #expect(one.detail == grokOne)
        #expect(two.detail == grokTwo)
    }

    @Test func plainUvInTerminalIsKeyedAsTheExecutableAsBefore() {
        let identity = identify([
            (Self.cliPath, nil),
            ("/opt/homebrew/bin/python3", ["python3", "/tmp/tool.py"]),
            ("/opt/homebrew/Cellar/uv/0.9.1/bin/uv", ["uv", "run", "tool.py"]),
            ("/bin/zsh", nil),
            (terminalApp, nil),
        ])
        #expect(identity.kind == .executable)
        #expect(identity.key == "executable:/opt/homebrew/Cellar/uv/*/bin/uv")
        #expect(identity.displayName == "uv")
    }

    @Test func aBundledHelperUnderClaudeIsClaudeNotTheApp() {
        let docker = "/Applications/OrbStack.app/Contents/MacOS/xbin/docker-tools"
        let viaDocker = identify([
            (Self.cliPath, nil),
            (docker, ["/Users/someone/.orbstack/bin/docker", "ps"]),
            (claudePath, ["/Users/someone/.local/bin/claude"]),
        ])
        #expect(viaDocker.key == claudeKey)
        #expect(viaDocker.kind == .agentCLI)
        #expect(viaDocker.displayName == "Claude Code")
        #expect(!viaDocker.key.contains("OrbStack"))

        let op = "/Applications/1Password.app/Contents/MacOS/op"
        let viaOp = identify([
            (Self.cliPath, nil),
            (op, ["op", "run", "--", "gate425"]),
            (claudePath, ["/Users/someone/.local/bin/claude"]),
        ], firstPID: 800)
        #expect(viaOp.key == claudeKey)
        #expect(viaOp.key != "app:/Applications/1Password.app")

        let kubectl = "/Applications/OrbStack.app/Contents/MacOS/xbin/kubectl"
        let viaKubectl = identify([
            (Self.cliPath, nil),
            (kubectl, ["/Users/someone/.orbstack/bin/kubectl", "get", "pods"]),
            (claudePath, ["/Users/someone/.local/bin/claude"]),
        ], firstPID: 700)
        #expect(viaKubectl.key == claudeKey)
        #expect(!viaKubectl.key.contains("OrbStack"))

        let opencode = identify([
            (Self.cliPath, nil),
            ("/opt/homebrew/bin/opencode", ["opencode"]),
            ("/bin/zsh", nil),
            (terminalApp, nil),
        ], firstPID: 640)
        #expect(opencode.kind == .agentCLI)
        #expect(opencode.displayName == "opencode")
        #expect(opencode.key == "agent:/opt/homebrew/bin/opencode")
    }

    @Test func grokTypedInATerminalIsGrokOnEveryTab() {
        func tab(_ pid: pid_t) -> AgentClientIdentity {
            identify([
                (Self.cliPath, nil),
                (grokOne, ["grok"]),
                ("/bin/zsh", nil),
                ("/usr/bin/login", nil),
                (terminalApp, nil),
            ], firstPID: pid)
        }
        let first = tab(500)
        let second = tab(700)
        #expect(first.kind == .agentCLI)
        #expect(first.key == grokKey)
        #expect(first == second)
    }

    @Test func programNameAndKnownAgentMatching() {
        #expect(AgentClientClassifier.programName("grok-1.0.77-macos-aarch64") == "grok")
        #expect(AgentClientClassifier.programName("codex-aarch64-apple-darwin") == "codex")
        #expect(AgentClientClassifier.programName("cursor-agent") == "cursor-agent")
        #expect(AgentClientClassifier.programName("cli.js") == "cli")
        #expect(AgentClientClassifier.programName("2.1.301") == "2.1.301")
        #expect(AgentClientClassifier.knownAgent(at: "/x/codex-aarch64-apple-darwin")?.displayName == "Codex")
        #expect(AgentClientClassifier.knownAgent(at: "/x/bin/cursor-agent")?.displayName == "Cursor Agent")
        #expect(AgentClientClassifier.knownAgent(at: "-m aider")?.displayName == "aider")
        #expect(AgentClientClassifier.knownAgent(at: "-m aider.main")?.displayName == "aider")
        #expect(AgentClientClassifier.knownAgent(at: claudePath)?.displayName == "Claude Code")
        #expect(AgentClientClassifier.knownAgent(at: "/opt/homebrew/bin/just") == nil)
        #expect(AgentClientClassifier.knownAgent(at: "/Applications/Codex.app/Contents/MacOS/Codex") == nil)
        let inApp = identify([(Self.cliPath, nil), ("/Applications/Codex.app/Contents/MacOS/Codex", nil)])
        #expect(inApp.key == "app:/Applications/Codex.app")
    }

    @Test func theRealInspectorWalksAMultiLevelChainPastShToTheTestHost() throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", "sleep 30 & echo $!; wait"]
        let out = Pipe()
        process.standardOutput = out
        try process.run()
        var childPID: pid_t = 0
        defer {
            if childPID > 0 { kill(childPID, SIGKILL) }
            process.terminate()
            process.waitUntilExit()
        }
        let line = try #require(
            String(decoding: out.fileHandleForReading.availableData, as: UTF8.self)
                .split(separator: "\n").first.map(String.init)
        )
        childPID = try #require(pid_t(line.trimmingCharacters(in: .whitespaces)))

        let inspector = DarwinProcessInspector()
        let child = try #require(inspector.record(for: childPID))
        #expect(child.parentPID == process.processIdentifier, "sleep sits below sh")
        let sh = try #require(inspector.record(for: process.processIdentifier))
        #expect(sh.parentPID == getpid(), "sh sits below the test host")
        let host = try #require(inspector.record(for: getpid()))
        let hostPath = try #require(host.executablePath)
        let bundle = try #require(
            AgentClientClassifier.outermostBundlePath(hostPath),
            "the test host is inside an .app: \(hostPath)"
        )

        let identity = AgentClientClassifier.identify(peerPID: childPID, inspector: inspector)
        #expect(identity.kind == .application, "walked past sh and ended at the host: \(identity.key)")
        #expect(identity.key == "app:\(bundle)")
        #expect(identity.detail == bundle)
    }

    @Test func everyProcessInsideOneAppBundleIsThatApp() {
        let plugin = identify([(Self.cliPath, nil), (cursorPlugin, nil)])
        let terminal = identify([(Self.cliPath, nil), ("/bin/zsh", nil), (cursorHelper, nil)], firstPID: 800)
        #expect(plugin.kind == .application)
        #expect(plugin.key == "app:/Applications/Cursor.app")
        #expect(plugin.displayName == "Cursor")
        #expect(plugin == terminal, "Cursor's helpers all count as Cursor")
    }

    @Test func twoDifferentHostsNeverShareAKey() {
        let cursor = identify([(Self.cliPath, nil), (cursorPlugin, nil)])
        let claude = identify([(Self.cliPath, nil), (claudePath, nil)])
        let codex = identify([(Self.cliPath, nil), ("/opt/homebrew/bin/codex", nil)])
        #expect(Set([cursor.key, claude.key, codex.key]).count == 3)
    }

    @Test func anInterpreterIsKeyedByScriptAndByItsOwnInstance() {
        let grokScript = "/opt/homebrew/lib/node_modules/grok-cli/dist/index.js"
        let first = identify([(Self.cliPath, nil), ("/opt/homebrew/bin/node", ["node", grokScript, "--model", "x"])])
        #expect(first.kind == .interpreter)
        #expect(first.displayName == "node index.js")
        #expect(first.key.hasPrefix("interpreter:/opt/homebrew/bin/node|\(grokScript)|"))

        let second = identify([(Self.cliPath, nil), ("/opt/homebrew/bin/node", ["node", grokScript])], firstPID: 700)
        #expect(first != second)

        let other = identify([(Self.cliPath, nil), ("/opt/homebrew/bin/node", ["node", "/tmp/other.js"])])
        #expect(first != other)
    }

    @Test func aTerminalIsOneClientPerTab() {
        let iTerm = "/Applications/iTerm.app/Contents/MacOS/iTerm2"
        let server = "/Users/someone/Library/Application Support/iTerm2/iTermServer-3.7.5"
        var table = FakeInspector()
        table.records[100] = process(100, parent: 99, start: 900, path: Self.cliPath)
        table.records[99] = process(99, parent: 98, start: 800, path: "/bin/zsh")
        table.records[98] = process(98, parent: 10, start: 700, path: "/usr/bin/login", argv: nil)
        table.records[200] = process(200, parent: 199, start: 900, path: Self.cliPath)
        table.records[199] = process(199, parent: 198, start: 800, path: "/bin/zsh")
        table.records[198] = process(198, parent: 10, start: 750, path: "/usr/bin/login", argv: nil)
        table.records[10] = process(10, parent: 9, start: 100, path: server)
        table.records[9] = process(9, parent: 1, start: 50, path: iTerm)

        let tabOne = AgentClientClassifier.identify(peerPID: 100, inspector: table)
        let tabTwo = AgentClientClassifier.identify(peerPID: 200, inspector: table)
        #expect(tabOne.kind == .terminal)
        #expect(tabOne.key == "terminal:\(server)|98@700")
        #expect(tabOne != tabTwo)

        let terminalAppIdentity = identify([
            (Self.cliPath, nil), ("/bin/zsh", nil), ("/usr/bin/login", nil),
            ("/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", nil),
        ])
        #expect(terminalAppIdentity.kind == .terminal)
        #expect(terminalAppIdentity.displayName == "Terminal")
    }

    // MARK: - Fail-safe: unattributed

    @Test func anOrphanedCLIIsOnlyItself() {
        var table = FakeInspector()
        table.records[300] = process(300, parent: 1, start: 42, path: Self.cliPath)
        let identity = AgentClientClassifier.identify(peerPID: 300, inspector: table)
        #expect(identity.kind == .unattributed)
        #expect(identity.key == "unattributed:300@42")
    }

    @Test func aParentThatStartedAfterItsChildIsAReusedPid() {
        var table = FakeInspector()
        table.records[300] = process(300, parent: 299, start: 42, path: Self.cliPath)
        table.records[299] = process(299, parent: 1, start: 43, path: claudePath)
        #expect(AgentClientClassifier.identify(peerPID: 300, inspector: table).kind == .unattributed)
    }

    @Test func anUnreadableParentOrPathIsUnattributed() {
        var table = FakeInspector()
        table.records[300] = process(300, parent: 299, start: 42, path: Self.cliPath)
        #expect(AgentClientClassifier.identify(peerPID: 300, inspector: table).kind == .unattributed)
        table.records[299] = process(299, parent: 1, start: 41, path: nil)
        #expect(AgentClientClassifier.identify(peerPID: 300, inspector: table).kind == .unattributed)
        #expect(AgentClientClassifier.identify(peerPID: 301, inspector: table).key == "unattributed:301@?")
    }

    @Test func aChainOfOnlyShellsBeyondTheDepthCapIsUnattributed() {
        let head: [(path: String?, argv: [String]?)] = [(Self.cliPath, nil)]
        let shells: [(path: String?, argv: [String]?)] = Array(
            repeating: ("/bin/zsh", nil), count: AgentClientClassifier.maxDepth + 2
        )
        #expect(identify(head + shells + [(claudePath, nil)]).kind == .unattributed)
    }

    @Test func unattributedIdentitiesOfDifferentProcessesDiffer() {
        #expect(AgentClientIdentity.unattributed(pid: 1, startTime: 5) != .unattributed(pid: 2, startTime: 5))
        #expect(AgentClientIdentity.unattributed(pid: 1, startTime: 5) != .unattributed(pid: 1, startTime: 6))
        #expect(AgentClientIdentity.unattributed(pid: nil, startTime: nil) != .unattributed(pid: nil, startTime: nil))
        #expect(AgentPeer(pid: 7).client.kind == .unattributed)
    }

    // MARK: - Helpers

    @Test func interpreterNamesAndScriptArguments() {
        for name in ["node", "bun", "deno", "python", "Python", "PYTHON", "python3", "python3.12", "pypy3", "ruby", "perl", "perl5.34", "php"] {
            #expect(AgentClientClassifier.isInterpreter(name), Comment(rawValue: name))
        }
        for name in ["nodemon", "pythonista", "claude", "codex", "zsh", "perlite"] {
            #expect(!AgentClientClassifier.isInterpreter(name), Comment(rawValue: name))
        }
        #expect(AgentClientClassifier.scriptArgument(["python3", "-u", "-m", "agent.cli"]) == "-m agent.cli")
        #expect(AgentClientClassifier.scriptArgument(["node", "--no-warnings", "/x/cli.js", "run"]) == "/x/cli.js")
        #expect(AgentClientClassifier.scriptArgument(["node"]) == nil)
        #expect(AgentClientClassifier.scriptArgument(["node", "-e"]) == nil)
        #expect(AgentClientClassifier.outermostBundlePath(cursorPlugin) == "/Applications/Cursor.app")
        #expect(AgentClientClassifier.outermostBundlePath(claudePath) == nil)
    }

    @Test func theDarwinInspectorReadsThisProcess() throws {
        let record = try #require(DarwinProcessInspector().record(for: getpid()))
        #expect(record.pid == getpid())
        #expect(record.parentPID == getppid())
        #expect(!(record.executablePath?.isEmpty ?? true))
        #expect(!(record.arguments?.isEmpty ?? true))
        #expect(DarwinProcessInspector().record(for: -1) == nil)
    }

    // MARK: - Host walk

    @Test func aVersionDirectoryAndACellarVersionAreOneClient() {
        let older = identify([
            (Self.cliPath, nil),
            ("/Users/someone/.local/share/claude/versions/2.1.317", ["/Users/someone/.local/bin/claude"]),
        ])
        let newer = identify([
            (Self.cliPath, nil),
            ("/Users/someone/.local/share/claude/versions/2.1.318", ["/Users/someone/.local/bin/claude"]),
        ], firstPID: 700)
        #expect(older.key == newer.key)
        #expect(older.detail == "/Users/someone/.local/share/claude/versions/2.1.317")
        #expect(newer.detail == "/Users/someone/.local/share/claude/versions/2.1.318")

        let cellar = "/opt/homebrew/Cellar/codex/1.2.3/bin/codex"
        let codex = identify([(Self.cliPath, nil), (cellar, nil)])
        #expect(codex.key == "agent:/opt/homebrew/Cellar/codex/*/bin/codex")
        #expect(codex.detail == cellar)
        let newerCodex = identify([(Self.cliPath, nil), ("/opt/homebrew/Cellar/codex/1.2.4/bin/codex", nil)], firstPID: 700)
        #expect(codex.key == newerCodex.key)
    }

    @Test func claudeInCursorsTerminalIsNotCursor() {
        let claude = identify([
            (Self.cliPath, nil),
            (claudePath, ["/Users/someone/.local/bin/claude"]),
            ("/bin/zsh", nil),
            (cursorHelper, nil),
        ])
        let cursor = identify([(Self.cliPath, nil), (cursorPlugin, nil)], firstPID: 700)
        #expect(claude.kind == .agentCLI)
        #expect(claude.key == claudeKey)
        #expect(claude.displayName == "Claude Code")
        #expect(cursor.key == "app:/Applications/Cursor.app")
        #expect(cursor.kind == .application)
    }

    @Test func systemPathToolsBetweenAnAppAndTheCLIAreSkipped() {
        let viaSshAgent = identify([
            (Self.cliPath, nil),
            ("/usr/bin/ssh-agent", ["ssh-agent"]),
            (cursorPlugin, nil),
        ])
        #expect(viaSshAgent.key == "app:/Applications/Cursor.app")
        let viaLibexec = identify([
            (Self.cliPath, nil),
            ("/usr/libexec/ssh-keysign", ["ssh-keysign"]),
            ("/bin/zsh", nil),
            (cursorHelper, nil),
        ], firstPID: 700)
        #expect(viaLibexec.key == "app:/Applications/Cursor.app")
        #expect(!AgentClientClassifier.isTool(path: "/opt/homebrew/bin/just", name: "just"))
        #expect(!AgentClientClassifier.isTool(path: "/opt/homebrew/Cellar/pinentry/1.3.3/bin/pinentry-curses", name: "pinentry-curses"))
        #expect(!AgentClientClassifier.isTool(path: "/opt/homebrew/bin/kubectl", name: "kubectl"))
        #expect(AgentClientClassifier.isTool(
            path: "/Applications/OrbStack.app/Contents/MacOS/xbin/kubectl",
            name: "kubectl"
        ))
        #expect(AgentClientClassifier.isTool(
            path: "/Applications/OrbStack.app/Contents/MacOS/xbin/docker-tools",
            name: "docker-tools",
            arguments: ["/Users/someone/.orbstack/bin/docker", "ps"]
        ))
        #expect(AgentClientClassifier.isTool(path: "/Applications/1Password.app/Contents/MacOS/op", name: "op"))
        #expect(!AgentClientClassifier.isTool(path: "/opt/homebrew/bin/opencode", name: "opencode"))
        #expect(AgentClientClassifier.isTool(path: "/usr/sbin/netstat", name: "netstat"))
    }

    @Test func sshAskpassOfTwoHostsAreTwoKeys() {
        let claude = identify([
            (Self.cliPath, nil),
            ("/usr/bin/ssh", ["/usr/bin/ssh"]),
            (claudePath, ["/Users/someone/.local/bin/claude"]),
        ])
        let cursor = identify([
            (Self.cliPath, nil),
            ("/usr/bin/ssh", ["/usr/bin/ssh"]),
            (cursorPlugin, nil),
        ], firstPID: 700)
        #expect(claude.key == claudeKey)
        #expect(cursor.key == "app:/Applications/Cursor.app")
        #expect(claude.key != cursor.key)
    }

    @Test func aToolAndAGitSubcommandAreSkippedUpToTheHost() {
        let viaGit = identify([
            (Self.cliPath, nil),
            ("/opt/homebrew/Cellar/git/2.47.0/libexec/git-core/git-credential-osxkeychain", nil),
            ("/usr/bin/git", nil),
            (claudePath, ["/Users/someone/.local/bin/claude"]),
        ])
        #expect(viaGit.key == claudeKey)

        let viaMake = identify([
            (Self.cliPath, nil),
            ("/usr/bin/make", nil),
            ("/Applications/Cursor.app/Contents/MacOS/Cursor", nil),
        ], firstPID: 700)
        #expect(viaMake.key == "app:/Applications/Cursor.app")
    }

    @Test func pythonInsideAnAppIsAnInterpreterAndWalksToTheHost() {
        let underClaude = identify([
            (Self.cliPath, nil),
            (xcodePython, ["Python", "/tmp/askpass.py"]),
            (claudePath, ["/Users/someone/.local/bin/claude"]),
        ])
        #expect(underClaude.key == claudeKey)
        #expect(!underClaude.key.contains("Xcode"))

        let inTerminal = identify([
            (Self.cliPath, nil),
            (xcodePython, ["Python", "/tmp/askpass.py"]),
            ("/bin/zsh", nil),
            (terminalApp, nil),
        ], firstPID: 700)
        #expect(inTerminal.kind == .interpreter)
        #expect(inTerminal.key.hasPrefix("interpreter:\(xcodePython)|/tmp/askpass.py|"))
        #expect(inTerminal.detail == "\(xcodePython) /tmp/askpass.py")
        #expect(!inTerminal.key.contains("Xcode.app/Contents/MacOS"))
    }

    @Test func aPythonBesideAnApprovedPythonDoesNotShareTheGrant() {
        let python = "/opt/homebrew/Cellar/python@3.15/3.15.2/Frameworks/Python.framework/Versions/3.15/Resources/Python.app/Contents/MacOS/Python"
        let otherBuild = "/opt/homebrew/Cellar/python@3.15/3.15.0/Frameworks/Python.framework/Versions/3.15/Resources/Python.app/Contents/MacOS/Python"
        let argv = ["python3", "/tmp/askpass.py"]
        let first = identify([(Self.cliPath, nil), (python, argv)])
        let beside = identify([(Self.cliPath, nil), (python, argv)], firstPID: 700)
        let other = identify([(Self.cliPath, nil), (otherBuild, argv)], firstPID: 600)
        #expect(first.kind == .interpreter)
        #expect(!first.key.hasPrefix("app:"))
        #expect(first.key != beside.key)
        #expect(first.key != other.key)
        let sameProcess = identify([(Self.cliPath, nil), (python, argv)], firstPID: 600)
        let otherFormula = identify([
            (Self.cliPath, nil),
            (python.replacingOccurrences(of: "python@3.15", with: "python@3.14"), argv),
        ], firstPID: 600)
        #expect(sameProcess.key != otherFormula.key)
        #expect(sameProcess.key.contains("/Cellar/python@3.15/*/"))
        #expect(otherFormula.key.contains("/Cellar/python@3.14/*/"))
        let sameFormulaNewBuild = identify([(Self.cliPath, nil), (otherBuild, argv)], firstPID: 600)
        #expect(sameProcess.key == sameFormulaNewBuild.key)

        let grok = "/Users/someone/.grok/downloads/grok-1.0.77-macos-aarch64"
        let underGrok = identify([
            (Self.cliPath, nil),
            (python, argv),
            (grok, ["grok"]),
        ], firstPID: 800)
        #expect(underGrok.key == grokKey)
        #expect(underGrok.detail == grok)
        #expect(underGrok.key != first.key)
        #expect(!underGrok.key.contains("Python"))
    }

    @Test func aCursorAgentUnderClaudeKeysToClaudeAndOneFromATerminalIsOneStableAgentKey() {
        let script = "/Users/someone/.local/share/cursor-agent/versions/2026.11.05-86047df/index.js"
        let underClaude = identify([
            (Self.cliPath, nil),
            (cursorAgentNode, ["node", script]),
            (claudePath, ["/Users/someone/.local/bin/claude"]),
        ])
        #expect(underClaude.key == claudeKey)

        let first = identify([
            (Self.cliPath, nil),
            (cursorAgentNode, ["node", script]),
            ("/bin/zsh", nil),
            (terminalApp, nil),
        ], firstPID: 800)
        let second = identify([
            (Self.cliPath, nil),
            (cursorAgentNode, ["node", script]),
            ("/bin/zsh", nil),
            (terminalApp, nil),
        ], firstPID: 700)
        #expect(first.kind == .agentCLI)
        #expect(first.key == "agent:/Users/someone/.local/share/cursor-agent/versions/*/index")
        #expect(first.displayName == "Cursor Agent")
        #expect(first == second)
        #expect(first.detail == "\(cursorAgentNode) \(script)")
    }

    @Test func aPythonScriptUnderATerminalCursorAgentKeysToThatAgent() {
        let python = "/opt/homebrew/Cellar/python@3.15/3.15.0/Frameworks/Python.framework/Versions/3.15/Resources/Python.app/Contents/MacOS/Python"
        let script = "/Users/someone/.local/share/cursor-agent/versions/2026.11.05-86047df/index.js"
        let identity = identify([
            (Self.cliPath, nil),
            (python, ["Python", "/tmp/tool.py"]),
            (cursorAgentNode, ["node", script]),
            ("/bin/zsh", nil),
            (terminalApp, nil),
        ])
        #expect(identity.kind == .agentCLI)
        #expect(identity.key == "agent:/Users/someone/.local/share/cursor-agent/versions/*/index")
        #expect(!identity.key.contains("Python"))
        #expect(identity.detail == "\(cursorAgentNode) \(script)")
    }

    @Test func tmuxAndScreenPanesAreTabs() {
        let viaScreen = identify([
            (Self.cliPath, nil),
            ("/bin/zsh", nil),
            ("/usr/bin/screen", nil),
        ])
        #expect(viaScreen.kind == .terminal)
        #expect(viaScreen.key.hasPrefix("terminal:/usr/bin/screen|"))

        let viaTmux = identify([
            (Self.cliPath, nil),
            ("/bin/zsh", nil),
            ("/opt/homebrew/Cellar/tmux/3.5/bin/tmux", nil),
        ], firstPID: 700)
        #expect(viaTmux.kind == .terminal)
        #expect(viaScreen.key != viaTmux.key)
    }

    @Test func anInterpreterBelowTheDepthCapOrAnUnreadableLinkIsThatInterpreter() {
        let python = "/usr/bin/python3"
        func shells(_ count: Int) -> [(path: String?, argv: [String]?)] {
            Array(repeating: ("/bin/zsh", nil), count: count)
        }
        let head: [(path: String?, argv: [String]?)] = [(Self.cliPath, nil), (python, ["python3", "/tmp/a.py"])]
        let capped = identify(head + shells(AgentClientClassifier.maxDepth - 1) + [(claudePath, nil)])
        #expect(capped.kind == .interpreter)
        #expect(capped.key.hasPrefix("interpreter:/usr/bin/python3|/tmp/a.py|"))
        let justInside = identify(head + shells(AgentClientClassifier.maxDepth - 2) + [(claudePath, nil)])
        #expect(justInside.key == claudeKey)

        var table = FakeInspector()
        table.records[300] = process(300, parent: 299, start: 42, path: Self.cliPath)
        table.records[299] = process(299, parent: 298, start: 41, path: python, argv: ["python3", "/tmp/a.py"])
        table.records[298] = process(298, parent: 1, start: 40, path: nil)
        let unreadable = AgentClientClassifier.identify(peerPID: 300, inspector: table)
        #expect(unreadable.kind == .interpreter)
        #expect(unreadable.key == "interpreter:/usr/bin/python3|/tmp/a.py|299@41")

        table.records[299] = process(299, parent: 298, start: 41, path: "/bin/zsh")
        table.records[298] = process(298, parent: 297, start: 40, path: claudePath, argv: ["claude"])
        table.records[297] = process(297, parent: 1, start: 39, path: nil)
        #expect(AgentClientClassifier.identify(peerPID: 300, inspector: table).key == claudeKey)
    }

    // MARK: - ClientIdentifyingPeerVerifier

    @Test func identifyingVerifierFillsClientFromTheInspector() throws {
        struct StubBase: AgentPeerVerifier {
            let peer: AgentPeer
            func verify(socket fd: Int32) throws -> AgentPeer { peer }
        }
        // No real socket: when audit-token read fails, the verifier keeps the base peer pid and
        // marks the client unattributed. A fake inspector is still injectable for the success path
        // once a token is available; this pins the fail-soft contract.
        var verifier = ClientIdentifyingPeerVerifier(base: StubBase(peer: AgentPeer(pid: 42)))
        verifier.inspector = FakeInspector()
        let peer = try verifier.verify(socket: -1)
        #expect(peer.pid == 42)
        #expect(peer.client.kind == .unattributed)
        #expect(peer.client.key == "unattributed:42@?")
    }
}
