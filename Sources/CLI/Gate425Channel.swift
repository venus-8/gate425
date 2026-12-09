import Darwin
import Foundation
import os

/// The real attempt: resolve the App Group socket and send one frame.
///
/// The CLI trusts `AgentChannelIdentity.serverRequirement` only. An unsigned build fails the
/// peer check (and has no App Group container), so it never talks to another unsigned build.
enum Gate425Channel {
    static func perform(_ request: AgentRequest, timeout: Duration) throws(AgentCallError) -> AgentJSON {
        let directory: URL
        do {
            directory = try AgentSocketPath.channelDirectory()
        } catch let error as AgentChannelError {
            throw AgentCallError(error)
        } catch {
            throw AgentCallError(.channelUnavailable("the App Group container could not be resolved"))
        }
        let client = AgentChannelClient(
            transport: UnixSocketAgentClientTransport(
                directory: directory,
                serverVerifier: CodeSigningPeerVerifier(
                    requirement: AgentChannelIdentity.serverRequirement
                )
            ),
            timeout: timeout
        )
        return try client.call(request, timeout: timeout)
    }
}

/// CLI entry for channel commands. Prints the answer or the error and returns the process status.
enum Gate425Commands {
    static func ping() -> Int32 {
        do {
            let result = try Gate425Channel.perform(
                AgentRequest(op: AgentOp.ping),
                timeout: AgentClientTimeout.connect
            )
            guard AgentOp.isPingResult(result) else {
                fputs("error: protocol_error: ping was not answered with pingResult\n", stderr)
                return GateExit.status(forCode: AgentErrorCode.protocolError.rawValue)
            }
            let data = try AgentJSONCoding.encode(result)
            print(String(decoding: data, as: UTF8.self))
            return GateExit.success
        } catch let error as AgentCallError {
            return report(error)
        } catch {
            fputs("error: internal_error: \(error)\n", stderr)
            return GateExit.failure
        }
    }

    static func status() -> Int32 {
        do {
            let result = try Gate425Channel.perform(
                AgentRequest(op: AgentOp.status),
                timeout: AgentClientTimeout.connect
            )
            let data = try AgentJSONCoding.encode(result)
            print(String(decoding: data, as: UTF8.self))
            return GateExit.success
        } catch let error as AgentCallError {
            return report(error)
        } catch {
            fputs("error: internal_error: \(error)\n", stderr)
            return GateExit.failure
        }
    }

    /// `gate425 github-token …`: the token alone on stdout.
    static func githubToken(arguments: [String]) -> Int32 {
        let invocation: GitHubTokenInvocation
        do {
            invocation = try GitHubTokenArguments.parseCLI(arguments)
        } catch {
            fputs("gate425: \(error.message)\n\n\(VersionLine.usage)", stderr)
            return GateExit.usage
        }
        do {
            let result = try Gate425Channel.perform(
                GitHubTokenArguments.makeRequest(invocation),
                timeout: AgentClientTimeout.operation
            )
            guard let token = GitHubTokenArguments.token(from: result) else {
                fputs("error: protocol_error: github_token result had no token\n", stderr)
                return GateExit.status(forCode: AgentErrorCode.protocolError.rawValue)
            }
            print(token)
            return GateExit.success
        } catch {
            return report(error)
        }
    }

    /// `gate425 infisical-secrets --identity <alias> --request <json-file|-> [--sh]`.
    /// Access token never printed. Default stdout is secrets or missing JSON.
    /// `--sh` prints `export` lines on success and keeps a miss off stdout so `eval` cannot run it.
    /// `--request -` reads stdin: the sandboxed tool cannot open a path in a git checkout.
    static func infisicalSecrets(arguments: [String]) -> Int32 {
        let parsed: (identity: String, items: [InfisicalSecretRequestItem], shell: Bool)
        do {
            parsed = try Self.parseInfisicalSecretsCLI(arguments)
        } catch {
            fputs("gate425: \(error.message)\n\n\(VersionLine.usage)", stderr)
            return GateExit.usage
        }
        let wire = ValidatedInfisicalSecretsArguments(identity: parsed.identity, items: parsed.items)
        do {
            let result = try Gate425Channel.perform(
                AgentRequest(
                    op: AgentOp.infisicalSecrets,
                    args: wire.wireArgs,
                    reason: "gate425 infisical-secrets"
                ),
                timeout: AgentClientTimeout.operation
            )
            guard let outcome = InfisicalSecretsCLIFormatting.processResult(result) else {
                fputs("error: protocol_error: infisical_secrets result had an unexpected shape\n", stderr)
                return GateExit.status(forCode: AgentErrorCode.protocolError.rawValue)
            }
            switch outcome {
            case .secrets(let stdout):
                if parsed.shell {
                    guard case .object(let object) = result,
                          case .object(let secrets)? = object["secrets"],
                          let rendered = InfisicalSecretsCLIFormatting.shellExports(secretsObject: secrets)
                    else {
                        fputs("gate425: a secret name is not a shell identifier.\n", stderr)
                        return GateExit.failure
                    }
                    print(rendered)
                    return GateExit.success
                }
                print(stdout)
                return GateExit.success
            case .missing(let stdout):
                if parsed.shell {
                    fputs(stdout + "\n", stderr)
                    return GateExit.failure
                }
                print(stdout)
                return GateExit.failure
            }
        } catch let error as AgentCallError {
            return report(error)
        } catch {
            fputs("error: internal_error: \(error)\n", stderr)
            return GateExit.failure
        }
    }

    /// `gate425 kv-env (--source <name> | --uid <uid>) KEY [KEY…]`. stdout is one
    /// `export KEY='value'` line per key in argument order, for `eval "$(…)"`; nothing is written
    /// to any file. All or nothing: a key the source lacks leaves stdout empty and names the keys
    /// on stderr (exit 7, `not_found`). No file reads, no stdin.
    static func kvEnv(arguments: [String]) -> Int32 {
        let parsed: ValidatedKVEnvArguments
        switch KVEnvCLIParser.parse(arguments) {
        case .success(let value):
            parsed = value
        case .failure(let error):
            fputs("gate425: \(error.message)\n\n\(VersionLine.usage)", stderr)
            return GateExit.usage
        }
        do {
            let result = try Gate425Channel.perform(
                AgentRequest(
                    op: AgentOp.kvEnv,
                    args: parsed.wireArgs,
                    reason: "gate425 kv-env"
                ),
                timeout: AgentClientTimeout.operation
            )
            guard let outcome = KVEnvCLIFormatting.process(result, keys: parsed.keys) else {
                fputs("error: protocol_error: kv_env result had an unexpected shape\n", stderr)
                return GateExit.status(forCode: AgentErrorCode.protocolError.rawValue)
            }
            switch outcome {
            case .exports(let lines):
                print(lines)
                return GateExit.success
            case .missing(let names):
                fputs(
                    "error: not_found: KV source \(parsed.selector.label) has no value for \(names.joined(separator: ", "))\n",
                    stderr
                )
                return GateExit.status(forCode: AgentErrorCode.notFound.rawValue)
            }
        } catch {
            return report(error)
        }
    }

    /// `gate425 aws-credential (--profile <name> | --uid <uid>)`. stdout is only the
    /// credential_process JSON.
    static func awsCredential(arguments: [String]) -> Int32 {
        awsCall(command: "aws-credential", arguments: arguments) { result in
            guard let object = AwsCredentialWire.credentialProcessObject(from: result),
                  let data = try? AgentJSONCoding.encode(object)
            else { return nil }
            // AWS SDK credential_process: stdout is the JSON object only, no trailing diagnostics.
            FileHandle.standardOutput.write(data)
            fputs("\n", stdout)
            return GateExit.success
        }
    }

    /// `gate425 aws-env (--profile <name> | --uid <uid>)`. stdout is `export` lines for
    /// `eval "$(…)"`; nothing is written to any file. Same broker op and grant as
    /// `aws-credential`: another output format of the same reply.
    static func awsEnv(arguments: [String]) -> Int32 {
        awsCall(command: "aws-env", arguments: arguments) { result in
            guard let lines = AwsCredentialWire.exportLines(from: result) else { return nil }
            print(lines)
            return GateExit.success
        }
    }

    /// Shared body of `aws-credential` and `aws-env`; `render` returns nil on an unexpected shape.
    private static func awsCall(
        command: String,
        arguments: [String],
        render: (AgentJSON) -> Int32?
    ) -> Int32 {
        let parsed: ValidatedAwsCredentialArguments
        switch AwsCredentialCLIParser.parse(arguments) {
        case .success(let value):
            parsed = value
        case .failure(let error):
            fputs("gate425: \(error.message)\n\n\(VersionLine.usage)", stderr)
            return GateExit.usage
        }
        do {
            let result = try Gate425Channel.perform(
                AgentRequest(
                    op: AgentOp.awsCredential,
                    args: parsed.wireArgs,
                    reason: "gate425 \(command)"
                ),
                timeout: AgentClientTimeout.operation
            )
            guard let status = render(result) else {
                fputs("error: protocol_error: aws_credential result had an unexpected shape\n", stderr)
                return GateExit.status(forCode: AgentErrorCode.protocolError.rawValue)
            }
            return status
        } catch let error as AgentCallError {
            return report(error)
        } catch {
            fputs("error: internal_error: \(error)\n", stderr)
            return GateExit.failure
        }
    }

    /// `gate425 infisical-token --identity <alias>`. Writes the token file; stdout is the path.
    static func infisicalToken(arguments: [String]) -> Int32 {
        let identity: String
        do {
            identity = try Self.parseRequiredIdentityFlag(arguments, command: "infisical-token")
        } catch {
            fputs("gate425: \(error.message)\n\n\(VersionLine.usage)", stderr)
            return GateExit.usage
        }
        do {
            let result = try Gate425Channel.perform(
                AgentRequest(
                    op: AgentOp.infisicalToken,
                    args: ["identity": .string(identity)],
                    reason: "gate425 infisical-token"
                ),
                timeout: AgentClientTimeout.operation
            )
            // Same directory / name / purge rules as MCP infisical_token delivery=file.
            let rewritten = try MCPTokenFileDelivery().deliverFileReply(
                from: result,
                now: Date(),
                includeHelpers: false
            )
            guard case .object(let object) = rewritten,
                  case .string(let path)? = object["token_file"], !path.isEmpty
            else {
                fputs("error: protocol_error: infisical_token file delivery had no token_file\n", stderr)
                return GateExit.status(forCode: AgentErrorCode.protocolError.rawValue)
            }
            print(path)
            return GateExit.success
        } catch let error as AgentCallError {
            return report(error)
        } catch {
            fputs("error: internal_error: \(error)\n", stderr)
            return GateExit.failure
        }
    }

    private struct InfisicalCLIUsageError: Error {
        let message: String
    }

    /// `--identity` and `--request` required. `--request -` is stdin. `--sh` is optional.
    /// No app call on failure. A `--sh` name that is not a shell identifier fails here too.
    private static func parseInfisicalSecretsCLI(
        _ arguments: [String]
    ) throws(InfisicalCLIUsageError) -> (identity: String, items: [InfisicalSecretRequestItem], shell: Bool) {
        let flags: InfisicalSecretsCLIFlags
        switch InfisicalSecretsCLIFlags.parse(arguments) {
        case .success(let parsed):
            flags = parsed
        case .failure(let error):
            throw InfisicalCLIUsageError(message: error.message)
        }
        let data: Data
        if flags.requestPath == "-" {
            if isatty(STDIN_FILENO) != 0 {
                throw InfisicalCLIUsageError(message: "--request - reads the JSON array from stdin.")
            }
            data = FileHandle.standardInput.readDataToEndOfFile()
        } else {
            do {
                data = try Data(contentsOf: URL(fileURLWithPath: flags.requestPath))
            } catch {
                throw InfisicalCLIUsageError(message: "could not read request file.")
            }
        }
        let items: [InfisicalSecretRequestItem]
        do {
            items = try ValidatedInfisicalSecretsArguments.parseRequestArray(from: data)
        } catch let error as AgentCallError {
            throw InfisicalCLIUsageError(message: error.message)
        } catch {
            throw InfisicalCLIUsageError(message: "request file must be a JSON array of secret objects.")
        }
        if flags.shell {
            for item in items where !InfisicalSecretsCLIFormatting.isShellIdentifier(item.name) {
                throw InfisicalCLIUsageError(message: "secret name \(item.name) is not a shell identifier.")
            }
        }
        return (flags.identity, items, flags.shell)
    }

    private static func parseRequiredIdentityFlag(
        _ arguments: [String],
        command: String
    ) throws(InfisicalCLIUsageError) -> String {
        var identity: String?
        var index = 0
        while index < arguments.count {
            let flag = arguments[index]
            switch flag {
            case "--identity":
                guard index + 1 < arguments.count else {
                    throw InfisicalCLIUsageError(message: "--identity needs a value.")
                }
                let trimmed = arguments[index + 1].trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else {
                    throw InfisicalCLIUsageError(message: "--identity needs a value.")
                }
                identity = trimmed
                index += 2
            default:
                throw InfisicalCLIUsageError(message: "Unknown argument \(flag).")
            }
        }
        guard let identity else {
            throw InfisicalCLIUsageError(message: "--identity is required.")
        }
        _ = command
        return identity
    }

    /// `gate425 git-credential get|store|erase`. Stdin is the git credential protocol.
    static func gitCredential(action: GitCredentialProtocol.Action) -> Int32 {
        let stdin = readStdin()
        switch action {
        case .store, .erase:
            return GateExit.success
        case .get:
            switch GitCredentialProtocol.resolve(GitCredentialProtocol.parse(stdin)) {
            case .unsupported:
                // Quiet fallthrough: nothing on stdout or stderr.
                return GateExit.failure
            case .request(let owner, let repo, let reason):
                do {
                    let result = try Gate425Channel.perform(
                        GitHubTokenArguments.makeRequest(
                            GitHubTokenInvocation(
                                owner: owner,
                                repo: repo,
                                repos: nil,
                                permissions: [:],
                                ttlHours: nil,
                                reason: reason
                            )
                        ),
                        timeout: AgentClientTimeout.operation
                    )
                    guard let token = GitHubTokenArguments.token(from: result) else {
                        fputs("error: protocol_error: github_token result had no token\n", stderr)
                        return GateExit.status(forCode: AgentErrorCode.protocolError.rawValue)
                    }
                    // Exact bytes: no extra print() newline.
                    FileHandle.standardOutput.write(Data(GitCredentialProtocol.successOutput(token: token).utf8))
                    return GateExit.success
                } catch {
                    return report(error)
                }
            }
        }
    }

    /// `gate425 mcp`: newline-delimited JSON-RPC on stdio until EOF.
    ///
    /// When `make local` replaces the on-disk binary, the next non-empty line triggers an
    /// in-place re-exec (`execv`) so the peer check sees the new file. Resume state travels
    /// in `GATE425_MCP_RESUME`. Stdin is unbuffered so no bytes sit past the current line.
    static func mcp() -> Int32 {
        // Drop the resume env before anything this process might spawn can see it.
        let resumePayload = takeResumePayload()

        setvbuf(stdin, nil, _IONBF, 0)

        let launchIdentity = MCPReexecSupport.launchIdentity()
        let appInfo = VersionLine.enclosingAppInfo()
        let version = VersionLine.line(info: appInfo) ?? "gate425"
        let serverFields = VersionLine.serverFields(info: appInfo)
        let server = Gate425MCPServer(versionLine: version, serverInfo: serverFields) { request, timeout in
            try Gate425Channel.perform(request, timeout: timeout)
        }
        // Drop expired delivery files left by earlier MCP sessions.
        server.purgeExpiredTokenFiles()

        let parent = getppid()
        AgentTrace.mcp.notice(
            "mcp start pid=\(getpid(), privacy: .public) ppid=\(parent, privacy: .public) parent=\(processName(parent), privacy: .public) client=\(resumePayload?.clientName ?? "-", privacy: .public) resumed=\(resumePayload != nil, privacy: .public) build=\(version, privacy: .public)"
        )
        let signalSources = logTerminationSignals()

        // Resume: list_changed first so the host refreshes tools, then the pending line.
        if let resume = resumePayload {
            for line in server.responsesAfterResume(clientName: resume.clientName, line: resume.line) {
                writeMCPResponse(line)
            }
        }

        withExtendedLifetime(signalSources) {
            while let line = readLine(strippingNewline: true) {
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty, let launch = launchIdentity {
                    maybeReexec(launch: launch, line: line, clientName: server.session.clientName)
                }
                writeMCPResponse(server.handle(line))
            }
        }
        AgentTrace.mcp.notice(
            "mcp exit pid=\(getpid(), privacy: .public): stdin closed by the host (client=\(server.session.clientName ?? "-", privacy: .public))"
        )
        return GateExit.success
    }

    /// Signals that end an MCP child without a word: pkill, the host shutting down, a terminal.
    /// Each is logged, then the process exits as the default action would (128 + signal).
    private static let loggedSignals: [Int32] = [SIGTERM, SIGHUP, SIGINT]

    /// Route `loggedSignals` through dispatch sources so their arrival is logged. The caller holds
    /// the sources for the life of the stdio loop.
    private static func logTerminationSignals() -> [DispatchSourceSignal] {
        loggedSignals.map { sig in
            signal(sig, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: sig, queue: .global(qos: .utility))
            source.setEventHandler {
                AgentTrace.mcp.notice(
                    "mcp exit pid=\(getpid(), privacy: .public): signal \(sig, privacy: .public) (\(String(cString: strsignal(sig)), privacy: .public)) from outside"
                )
                exit(128 + sig)
            }
            source.resume()
            return source
        }
    }

    /// `proc_name` of `pid`, or `?` when it cannot be read.
    private static func processName(_ pid: pid_t) -> String {
        var buffer = [CChar](repeating: 0, count: 256)
        guard proc_name(pid, &buffer, UInt32(buffer.count)) > 0 else { return "?" }
        return String(decoding: buffer.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)), as: UTF8.self)
    }

    /// `unsetenv` first, then decode. Decode failure → one stderr line, treat as no resume.
    private static func takeResumePayload() -> MCPResume.Payload? {
        guard let raw = getenv(MCPResume.envKey) else { return nil }
        let encoded = String(cString: raw)
        unsetenv(MCPResume.envKey)
        guard let payload = MCPResume.decode(encoded) else {
            fputs("gate425 mcp: ignoring malformed \(MCPResume.envKey)\n", stderr)
            return nil
        }
        return payload
    }

    /// If the binary at `launch.path` was replaced, re-exec with the pending line. On `execv`
    /// failure, log and return so the caller handles the line in this process.
    private static func maybeReexec(launch: MCPResume.Identity, line: String, clientName: String?) {
        let current = MCPReexecSupport.identity(at: launch.path)
        guard MCPResume.decide(launch: launch, current: current) == .reexec else { return }
        let payload = MCPResume.Payload(clientName: clientName, line: line)
        guard let encoded = MCPResume.encode(payload) else {
            fputs("gate425 mcp: could not encode resume payload\n", stderr)
            AgentTrace.mcp.error("mcp re-exec skipped: could not encode resume payload")
            return
        }
        AgentTrace.mcp.notice(
            "mcp re-exec pid=\(getpid(), privacy: .public): binary replaced at \(launch.path, privacy: .public) (inode \(launch.inode, privacy: .public) → \(current.map { String($0.inode) } ?? "missing", privacy: .public))"
        )
        // An ignored disposition survives execv: hand the new image the defaults; it installs its own.
        for sig in loggedSignals { signal(sig, SIG_DFL) }
        let err = MCPReexecSupport.reexec(path: launch.path, resumeEncoded: encoded)
        for sig in loggedSignals { signal(sig, SIG_IGN) }
        fputs("gate425 mcp: re-exec failed: \(String(cString: strerror(err)))\n", stderr)
        AgentTrace.mcp.error("mcp re-exec failed: \(String(cString: strerror(err)), privacy: .public); serving from the old image")
    }

    private static func writeMCPResponse(_ response: String?) {
        guard let response else { return }
        FileHandle.standardOutput.write(Data((response + "\n").utf8))
        fflush(stdout)
    }

    private static func report(_ error: AgentCallError) -> Int32 {
        fputs("error: \(error.code): \(error.message)\n", stderr)
        return GateExit.status(forCode: error.code)
    }

    private static func readStdin() -> String {
        if let data = try? FileHandle.standardInput.readToEnd(), !data.isEmpty {
            return String(decoding: data, as: UTF8.self)
        }
        return ""
    }
}
