import Darwin
import Foundation

// Entry point of the embedded `gate425` tool. Top-level code, not `@main`:
// this target also compiles VersionLine.swift, and the two share one module.
//
// stdout is the result, or the MCP JSON-RPC stream. Diagnostics go to stderr.
// SIGPIPE is ignored so a closed pipe is an error return, not a kill.

signal(SIGPIPE, SIG_IGN)
setvbuf(stdout, nil, _IONBF, 0)

let arguments = Array(CommandLine.arguments.dropFirst())

if arguments == ["--version"] {
    guard let line = VersionLine.line(info: VersionLine.enclosingAppInfo()) else {
        fputs("gate425 (version unknown)\n", stderr)
        exit(1)
    }
    print(line)
    exit(0)
}

if arguments == ["mcp"] {
    exit(Gate425Commands.mcp())
}

// On by default: Infisical secrets fetch and token-file for Ansible / Terragrunt.
if arguments.first == "infisical-secrets" {
    exit(Gate425Commands.infisicalSecrets(arguments: Array(arguments.dropFirst())))
}

if arguments.first == "infisical-token" {
    exit(Gate425Commands.infisicalToken(arguments: Array(arguments.dropFirst())))
}

// On by default: AWS SDK credential_process for R2. Not under GATE425_CLI_COMMANDS.
if arguments.first == "aws-credential" {
    exit(Gate425Commands.awsCredential(arguments: Array(arguments.dropFirst())))
}

// On by default: the same AWS profile as `export AWS_*` lines for `eval`.
if arguments.first == "aws-env" {
    exit(Gate425Commands.awsEnv(arguments: Array(arguments.dropFirst())))
}

// On by default: KV secrets as `export` lines for `eval` in a shell env file.
if arguments.first == "kv-env" {
    exit(Gate425Commands.kvEnv(arguments: Array(arguments.dropFirst())))
}

#if GATE425_CLI_COMMANDS
if arguments == ["ping"] {
    exit(Gate425Commands.ping())
}

if arguments == ["status"] {
    exit(Gate425Commands.status())
}

if arguments.first == "github-token" {
    exit(Gate425Commands.githubToken(arguments: Array(arguments.dropFirst())))
}

if arguments.first == "git-credential" {
    guard arguments.count == 2,
          let action = GitCredentialProtocol.Action(rawValue: arguments[1])
    else {
        fputs(VersionLine.usage, stderr)
        exit(GateExit.usage)
    }
    exit(Gate425Commands.gitCredential(action: action))
}
#else
if let command = arguments.first,
   ["ping", "status", "github-token", "git-credential"].contains(command)
{
    fputs("gate425: this command is off; agents use the MCP server: gate425 mcp\n", stderr)
    exit(GateExit.usage)
}
#endif

// `--help`, `-h` and no arguments are a request for the usage, on stdout.
// Anything else is a usage error: same text on stderr, exit 64.
let askedForHelp = arguments.isEmpty || arguments == ["--help"] || arguments == ["-h"]
fputs(VersionLine.usage, askedForHelp ? stdout : stderr)
exit(askedForHelp ? 0 : GateExit.usage)
