import Darwin
import Foundation

// Which AI client is behind a `gate425`
// connection. Public SDK API only (sysctl, libproc): `csops` would give a team ID but has no
// SDK header, and within the threat model (same-user processes out of scope) the path is as
// good a key. Wire data never decides identity.

/// What the kernel says about one process. Everything here is read by pid from inside the
/// sandbox; a field that could not be read is `nil`.
struct AgentProcessRecord: Sendable, Equatable {
    let pid: pid_t
    let parentPID: pid_t
    /// Process start, microseconds since 1970 (from `kinfo_proc.p_starttime`). Used to notice a
    /// pid reused mid-walk and to tell process instances apart.
    let startTime: UInt64
    let executablePath: String?
    /// `argv` (without the environment); `nil` when unreadable (e.g. a root-owned process).
    let arguments: [String]?
}

/// Reads process records. A seam so the classifier is tested on synthetic chains.
protocol AgentProcessInspecting: Sendable {
    func record(for pid: pid_t) -> AgentProcessRecord?
}

/// The real reader: `sysctl(KERN_PROC_PID)`, `proc_pidpath`, `sysctl(KERN_PROCARGS2)`.
struct DarwinProcessInspector: AgentProcessInspecting {
    func record(for pid: pid_t) -> AgentProcessRecord? {
        guard pid > 0 else { return nil }
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&mib, 4, &info, &size, nil, 0) == 0, size > 0, info.kp_proc.p_pid == pid else { return nil }
        let start = info.kp_proc.p_starttime
        let startTime = UInt64(max(0, start.tv_sec)) * 1_000_000 + UInt64(max(0, start.tv_usec))
        return AgentProcessRecord(
            pid: pid,
            parentPID: info.kp_eproc.e_ppid,
            startTime: startTime,
            executablePath: Self.path(of: pid),
            arguments: Self.arguments(of: pid)
        )
    }

    private static func path(of pid: pid_t) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(4 * MAXPATHLEN))
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        let bytes = buffer.prefix(Int(length)).prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }

    /// `KERN_PROCARGS2` layout: `int argc`, the executable path, NUL padding, then `argc`
    /// NUL-terminated arguments, then the environment (never read here).
    private static func arguments(of pid: pid_t) -> [String]? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return nil }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return nil }
        let argc = buffer.withUnsafeBytes { Int($0.loadUnaligned(as: Int32.self)) }
        guard argc > 0, argc < 4096 else { return nil }
        var index = MemoryLayout<Int32>.size
        // Skip the executable path and its NUL padding.
        while index < size, buffer[index] != 0 { index += 1 }
        while index < size, buffer[index] == 0 { index += 1 }
        var arguments: [String] = []
        while arguments.count < argc, index < size {
            let start = index
            while index < size, buffer[index] != 0 { index += 1 }
            arguments.append(String(decoding: buffer[start..<index], as: UTF8.self))
            index += 1
        }
        return arguments
    }
}

/// Turns a verified peer pid into the client identity. Pure apart from the inspector.
enum AgentClientClassifier {
    /// Ancestors looked at before giving up.
    static let maxDepth = 16

    /// Shells and launchers that only pass a command through. Skipped, never a key.
    static let passThroughNames: Set<String> = [
        "sh", "bash", "zsh", "dash", "fish", "nu", "csh", "tcsh", "ksh",
        "env", "login", "nohup", "timeout", "xargs", "script", "arch", "caffeinate", "time", "sudo",
    ]

    /// Never an AI host. Matched on the base name, case-insensitively, wherever the binary
    /// lives; `git-*` is every git subcommand (`git-lfs`, `git-credential-osxkeychain`).
    /// Anything under a SIP system path is also a tool, except a terminal or an interpreter,
    /// which are classified first (Terminal.app lives under `/System`, `/usr/bin/screen` is a
    /// pane boundary, and a SIP `python3` stays a per-process interpreter when no host is above).
    /// `docker` and `op` are here because their real path is inside an `.app`, which would
    /// stop the walk before the agent above. `op` is exact, so `opencode` is not a tool.
    /// `uv`, `just`, `mise`, `pnpm`, `aws` and `pinentry` are not: no `.app` boundary, and the
    /// walk already reaches an agent CLI above them. `kubectl` is a tool only inside an `.app`.
    static let toolNames: Set<String> = [
        "ssh", "scp", "sftp", "sshpass", "git", "rsync", "make", "gmake",
        "docker", "op",
    ]

    /// Known AI agent CLIs: the topmost one on the walk is the key, whatever runs between it
    /// and `gate425` (a grok worker, `uv`, `python`, an MCP server, a hook). Matched on the
    /// native executable's path or, when an interpreter runs it, on the script (or `-m`
    /// module): by `programName` of the file name, case-sensitively (an `.app`'s main executable
    /// is capitalised and stays an application), or by a directory run in the path when the file
    /// itself has a generic name (`cli.js`, `index.js`, a bare version for native Claude Code).
    struct KnownAgentCLI: Sendable {
        let displayName: String
        let programNames: Set<String>
        /// Consecutive path components, e.g. `["@anthropic-ai", "claude-code"]`.
        let directoryRuns: [[String]]
    }

    static let knownAgentCLIs: [KnownAgentCLI] = [
        KnownAgentCLI(displayName: "Claude Code", programNames: ["claude"],
                      directoryRuns: [["@anthropic-ai", "claude-code"], ["claude", "versions"]]),
        KnownAgentCLI(displayName: "Codex", programNames: ["codex"], directoryRuns: [["@openai", "codex"]]),
        KnownAgentCLI(displayName: "Grok", programNames: ["grok"], directoryRuns: []),
        KnownAgentCLI(displayName: "Cursor Agent", programNames: ["cursor-agent"],
                      directoryRuns: [["cursor-agent", "versions"]]),
        KnownAgentCLI(displayName: "Gemini CLI", programNames: ["gemini"], directoryRuns: [["@google", "gemini-cli"]]),
        KnownAgentCLI(displayName: "Copilot CLI", programNames: ["copilot"], directoryRuns: [["@github", "copilot"]]),
        KnownAgentCLI(displayName: "opencode", programNames: ["opencode"], directoryRuns: [["opencode-ai"]]),
        KnownAgentCLI(displayName: "aider", programNames: ["aider"], directoryRuns: []),
    ]

    /// Walk: up from the peer to the first boundary, which is a terminal or a tmux/screen pane,
    /// launchd, an unreadable or reused-pid link, the depth cap, or an `.app`. The topmost known
    /// agent CLI met on the way is the key, and an `.app` above it never is. Without one, the
    /// first other executable, else the boundary's `.app`, else the outermost interpreter, else
    /// the terminal tab, else unattributed.
    static func identify(peerPID: pid_t, inspector: any AgentProcessInspecting) -> AgentClientIdentity {
        guard let peer = inspector.record(for: peerPID) else {
            return .unattributed(pid: peerPID, startTime: nil)
        }
        let unattributed = AgentClientIdentity.unattributed(pid: peerPID, startTime: peer.startTime)
        var child = peer
        // The outermost interpreter seen. Used when the walk ends at a terminal, launchd, an
        // unreadable link or the depth cap with no agent CLI and no other executable below.
        var rememberedInterpreter: AgentProcessRecord?
        // The first executable that is not a shell, interpreter, tool or agent CLI: the host.
        // The walk does not stop there, so an agent CLI above it still wins.
        var firstExecutable: AgentClientIdentity?
        // Overwritten on every match, so the last one written is the topmost.
        var topmostAgent: AgentClientIdentity?

        func ending(at boundary: AgentClientIdentity?) -> AgentClientIdentity {
            topmostAgent ?? firstExecutable ?? boundary ?? rememberedInterpreter.map(interpreterIdentity) ?? unattributed
        }

        for _ in 0..<maxDepth {
            guard child.parentPID > 1, let parent = inspector.record(for: child.parentPID) else {
                return ending(at: nil)
            }
            // A parent that started after its child is a reused pid, not the real parent.
            guard parent.startTime <= child.startTime, let path = parent.executablePath, !path.isEmpty else {
                return ending(at: nil)
            }
            let name = baseName(path)
            if passThroughNames.contains(name) {
                child = parent
                continue
            }
            // Before the `.app` rule: `Python.app/Contents/MacOS/Python` is an interpreter,
            // not the bundle that contains it (Xcode.app).
            if isInterpreter(name) {
                if let script = scriptArgument(parent.arguments), let agent = knownAgent(at: script) {
                    topmostAgent = agentIdentity(agent, interpreter: path, script: script)
                } else {
                    rememberedInterpreter = parent
                }
                child = parent
                continue
            }
            if isTerminal(path) {
                // `child` is the process right below the terminal: the tab's login or shell.
                // A remembered interpreter is more specific than the tab.
                let tab = rememberedInterpreter == nil
                    ? AgentClientIdentity(
                        key: "terminal:\(path)|\(child.pid)@\(child.startTime)",
                        kind: .terminal,
                        displayName: outermostBundleName(path) ?? name,
                        detail: path
                    )
                    : nil
                return ending(at: tab)
            }
            // Before the `.app` rule, so a CLI bundled in an app's resources counts as the CLI;
            // the program names are lowercase and an app's main executable is not.
            if let agent = knownAgent(at: path) {
                topmostAgent = agentIdentity(agent, interpreter: nil, script: path)
                child = parent
                continue
            }
            if isTool(path: path, name: name, arguments: parent.arguments) {
                child = parent
                continue
            }
            if let bundle = outermostBundlePath(path) {
                return ending(at: AgentClientIdentity(
                    key: "app:\(bundle)",
                    kind: .application,
                    displayName: outermostBundleName(path) ?? name,
                    detail: bundle
                ))
            }
            if firstExecutable == nil {
                let argv0 = parent.arguments?.first.map(baseName).flatMap { $0.isEmpty ? nil : $0 }
                firstExecutable = AgentClientIdentity(
                    key: "executable:\(normalizeVersionPath(path))",
                    kind: .executable,
                    displayName: argv0 ?? name,
                    detail: path
                )
            }
            child = parent
        }
        return ending(at: nil)
    }

    /// The known agent CLI at an executable path, a script path or a `-m module` argument.
    static func knownAgent(at location: String) -> KnownAgentCLI? {
        let program: String
        if location.hasPrefix("-m ") {
            program = String(location.dropFirst(3)).split(separator: ".").first.map(String.init) ?? ""
        } else {
            program = programName(baseName(location))
        }
        let components = location.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        return knownAgentCLIs.first { cli in
            cli.programNames.contains(program) || cli.directoryRuns.contains { run in
                components.count >= run.count
                    && (0...(components.count - run.count)).contains { Array(components[$0..<($0 + run.count)]) == run }
            }
        }
    }

    /// The program in a file name, without the script extension, version or platform suffix:
    /// `grok-1.0.77-macos-aarch64` → `grok`, `codex-aarch64-apple-darwin` → `codex`,
    /// `cursor-agent` → `cursor-agent`, `cli.js` → `cli`. A name that starts with a digit
    /// (`2.1.301`) is returned as it is.
    static func programName(_ fileName: String) -> String {
        var name = fileName
        for suffix in [".js", ".mjs", ".cjs", ".py"] where name.hasSuffix(suffix) {
            name.removeLast(suffix.count)
            break
        }
        var kept: [Substring] = []
        for part in name.split(separator: "-", omittingEmptySubsequences: false) {
            if part.first?.isNumber == true || platformWords.contains(part.lowercased()) { break }
            kept.append(part)
        }
        return kept.isEmpty ? name : kept.joined(separator: "-")
    }

    private static let platformWords: Set<String> = [
        "macos", "darwin", "apple", "aarch64", "arm64", "x86_64", "x64", "universal",
    ]

    /// No version and no process instance in the key: version directories become `*`
    /// (`normalizeVersionPath`) and the file name becomes its `programName`. `detail` keeps the
    /// real path, and the script after the interpreter when there is one.
    private static func agentIdentity(_ agent: KnownAgentCLI, interpreter: String?, script: String) -> AgentClientIdentity {
        let location: String
        if script.hasPrefix("-m ") {
            location = "\(normalizeVersionPath(interpreter ?? "")) \(script)"
        } else {
            var parts = normalizeVersionPath(script).split(separator: "/", omittingEmptySubsequences: false).map(String.init)
            if let last = parts.last, !last.isEmpty {
                parts[parts.count - 1] = programName(last)
            }
            location = parts.joined(separator: "/")
        }
        return AgentClientIdentity(
            key: "agent:\(location)",
            kind: .agentCLI,
            displayName: agent.displayName,
            detail: interpreter.map { "\($0) \(script)" } ?? script
        )
    }

    /// `versions/<component>` and Homebrew `Cellar/<name>/<component>` become `*` in grant
    /// keys only. The sheet's `detail` keeps the path the kernel returned.
    static func normalizeVersionPath(_ path: String) -> String {
        var parts = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        var index = 0
        while index < parts.count {
            if parts[index] == "versions", index + 1 < parts.count {
                parts[index + 1] = "*"
                index += 2
                continue
            }
            if parts[index] == "Cellar", index + 2 < parts.count {
                parts[index + 2] = "*"
                index += 3
                continue
            }
            index += 1
        }
        return parts.joined(separator: "/")
    }

    private static func interpreterIdentity(_ process: AgentProcessRecord) -> AgentClientIdentity {
        let path = process.executablePath ?? ""
        let name = baseName(path)
        let script = scriptArgument(process.arguments)
        let keyScript = script.map(normalizeVersionPath) ?? ""
        return AgentClientIdentity(
            key: "interpreter:\(normalizeVersionPath(path))|\(keyScript)|\(process.pid)@\(process.startTime)",
            kind: .interpreter,
            displayName: script.map { "\(name) \(baseName($0))" } ?? name,
            detail: script.map { "\(path) \($0)" } ?? path
        )
    }

    /// `arguments` is argv. `proc_pidpath` resolves a symlink into an `.app`
    /// (`docker` → `OrbStack.app/.../docker-tools`); the invoked name is argv[0]. Without
    /// that match the `.app` boundary would stop the walk and the helper would be the key.
    static func isTool(path: String, name: String, arguments: [String]? = nil) -> Bool {
        if isToolName(name) { return true }
        if let argv0 = arguments?.first.map(baseName), isToolName(argv0) { return true }
        // Outside an `.app`, kubectl is the first other executable. Inside one, that
        // bundle is the boundary and the agent above it would never be seen.
        if outermostBundlePath(path) != nil, invokedName(name, arguments: arguments) == "kubectl" {
            return true
        }
        for prefix in ["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/libexec/", "/System/"]
        where path.hasPrefix(prefix) {
            return true
        }
        return false
    }

    private static func isToolName(_ name: String) -> Bool {
        let lower = name.lowercased()
        return toolNames.contains(lower) || lower.hasPrefix("git-")
    }

    private static func invokedName(_ name: String, arguments: [String]?) -> String {
        if let argv0 = arguments?.first.map(baseName), !argv0.isEmpty { return argv0.lowercased() }
        return name.lowercased()
    }

    // MARK: Helpers (internal for tests)

    static func baseName(_ path: String) -> String {
        path.split(separator: "/", omittingEmptySubsequences: true).last.map(String.init) ?? path
    }

    /// `node`, `bun`, `deno`, `python`, `python3`, `python3.12`, `pypy3`, `ruby`, `perl`,
    /// `perl5.34`, `php`. Case-insensitive: `Python.app/Contents/MacOS/Python` counts.
    static func isInterpreter(_ name: String) -> Bool {
        let name = name.lowercased()
        if ["node", "nodejs", "bun", "deno", "ruby", "php"].contains(name) { return true }
        for prefix in ["python", "pypy", "perl"] where name.hasPrefix(prefix) {
            let rest = name.dropFirst(prefix.count)
            if rest.allSatisfy({ $0.isNumber || $0 == "." }) { return true }
        }
        return false
    }

    /// The program an interpreter runs: the first argument after `argv[0]` that is not an
    /// option; `-m module` for Python. `nil` when there is none (a REPL, `-e` code).
    static func scriptArgument(_ arguments: [String]?) -> String? {
        guard let arguments, arguments.count > 1 else { return nil }
        var index = 1
        while index < arguments.count {
            let argument = arguments[index]
            if argument == "-m", index + 1 < arguments.count { return "-m \(arguments[index + 1])" }
            if argument == "--" { return index + 1 < arguments.count ? arguments[index + 1] : nil }
            if !argument.hasPrefix("-") { return argument }
            index += 1
        }
        return nil
    }

    private static let terminalBundles: Set<String> = [
        "Terminal.app", "iTerm.app", "Ghostty.app", "WezTerm.app", "Alacritty.app", "kitty.app", "Warp.app",
    ]

    static func isTerminal(_ path: String) -> Bool {
        let name = baseName(path)
        // A pane is a tab: `screen` ships in `/usr/bin`, so this runs before the SIP-tool skip.
        if name.lowercased() == "tmux" || name.lowercased() == "screen" { return true }
        if name.hasPrefix("iTermServer") { return true }
        guard let bundle = outermostBundlePath(path) else { return false }
        return terminalBundles.contains(baseName(bundle))
    }

    /// `/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor
    /// Helper` → `/Applications/Cursor.app`.
    static func outermostBundlePath(_ path: String) -> String? {
        let components = path.split(separator: "/", omittingEmptySubsequences: false)
        guard let index = components.firstIndex(where: { $0.hasSuffix(".app") && $0.count > 4 }) else { return nil }
        return components[...index].joined(separator: "/")
    }

    static func outermostBundleName(_ path: String) -> String? {
        outermostBundlePath(path).map { String(baseName($0).dropLast(4)) }
    }
}

/// The app's peer verifier: the unchanged code-signing check, then the client identity from the
/// audit token's pid. Identification never fails the connection; a chain it cannot attribute
/// yields the per-process identity, which shares a grant with nobody.
struct ClientIdentifyingPeerVerifier: AgentPeerVerifier {
    let base: any AgentPeerVerifier
    var inspector: any AgentProcessInspecting = DarwinProcessInspector()

    func verify(socket fd: Int32) throws -> AgentPeer {
        let verified = try base.verify(socket: fd)
        // The same token the check above verified; `val.5` is its pid (`audit_token_to_pid`).
        guard let token = try? UnixSocket.peerAuditToken(fd) else {
            return AgentPeer(pid: verified.pid, client: .unattributed(pid: verified.pid, startTime: nil))
        }
        let pid = pid_t(bitPattern: token.val.5)
        return AgentPeer(pid: verified.pid, client: AgentClientClassifier.identify(peerPID: pid, inspector: inspector))
    }
}
