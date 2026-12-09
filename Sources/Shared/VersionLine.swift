import Darwin
import Foundation

/// The real path of this process, then the `.app` three components above it.
///
/// `proc_pidpath` is the kernel's path of the running image. `Bundle.main` and
/// `CommandLine.arguments[0]` name the symlink the tool was started through
/// (`~/.local/bin/gate425`), and resolving that symlink from the sandboxed tool
/// fails.
enum BundleLocation {
    static func appBundleURL(executable: URL) -> URL? {
        let resolved = executable.resolvingSymlinksInPath()
        let app = resolved
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        guard app.pathExtension == "app" else { return nil }
        return app
    }

    static func embeddedExecutableURL() -> URL {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        if proc_pidpath(getpid(), &buffer, UInt32(buffer.count)) > 0 {
            let path = String(
                decoding: buffer.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)),
                as: UTF8.self
            )
            return URL(fileURLWithPath: path)
        }
        if let url = Bundle.main.executableURL { return url }
        return URL(fileURLWithPath: CommandLine.arguments[0])
    }
}

/// The `gate425 --version` line: `gate425 <marketing> (<build>) · <revision>`.
///
/// Compiled into the app (Gate425Tests hosts it) and into the `gate425` tool.
/// `CLI/main.swift` stays out of the app; it is the tool's entry point.
/// The line is read from Gate425.app's Info.plist. The tool's own embedded
/// plist carries no `GitRevision`.
enum VersionLine {
#if GATE425_CLI_COMMANDS
    static let usage = """
        usage: gate425 [--version]
               gate425 ping
               gate425 status
               gate425 git-credential get|store|erase
               gate425 github-token (--repo owner/repo | --owner owner)
                                    [--permission key=level]...
                                    [--ttl-hours N] --reason text
               gate425 infisical-secrets --identity <alias> --request <json-file|-> [--sh]
               gate425 infisical-token --identity <alias>
               gate425 aws-credential (--profile <name> | --uid <uid>)
               gate425 aws-env (--profile <name> | --uid <uid>)
               gate425 kv-env (--source <name> | --uid <uid>) KEY [KEY...]
               gate425 mcp

        """
#else
    static let usage = """
        usage: gate425 [--version]
               gate425 mcp
               gate425 infisical-secrets --identity <alias> --request <json-file|-> [--sh]
               gate425 infisical-token --identity <alias>
               gate425 aws-credential (--profile <name> | --uid <uid>)
               gate425 aws-env (--profile <name> | --uid <uid>)
               gate425 kv-env (--source <name> | --uid <uid>) KEY [KEY...]

        """
#endif

    static func format(marketing: String, build: String, revision: String) -> String {
        "gate425 \(marketing) (\(build)) · \(revision)"
    }

    static func line(info: [String: Any]?) -> String? {
        guard let info,
              let marketing = info["CFBundleShortVersionString"] as? String,
              let build = info["CFBundleVersion"] as? String,
              let revision = info["GitRevision"] as? String
        else { return nil }
        return format(marketing: marketing, build: build, revision: revision)
    }

    /// `version` / `build` / `commit` for catalog/status: only known keys, never invented.
    static func serverFields(info: [String: Any]?) -> [String: String] {
        guard let info else { return [:] }
        var fields: [String: String] = [:]
        if let version = info["CFBundleShortVersionString"] as? String, !version.isEmpty {
            fields["version"] = version
        }
        if let build = info["CFBundleVersion"] as? String, !build.isEmpty {
            fields["build"] = build
        }
        if let commit = info["GitRevision"] as? String, !commit.isEmpty {
            fields["commit"] = commit
        }
        return fields
    }

    /// Answering process fields (app Info.plist). Empty when the host has none.
    static func processServerFields() -> [String: String] {
        serverFields(info: Bundle.main.infoDictionary)
    }

    /// Wire object for `server` / `mcp`; nil when every key is empty.
    static func versionObject(_ fields: [String: String]) -> AgentJSON? {
        var object: [String: AgentJSON] = [:]
        for key in ["version", "build", "commit"] {
            if let value = fields[key], !value.isEmpty {
                object[key] = .string(value)
            }
        }
        return object.isEmpty ? nil : .object(object)
    }

    /// `gate425 <short> (<build>)` for the catalog tool description suffix.
    static func catalogBuildLabel(from serverFields: [String: String]) -> String? {
        guard let version = serverFields["version"], let build = serverFields["build"] else {
            return nil
        }
        return "gate425 \(version) (\(build))"
    }

    /// Info.plist of the enclosing Gate425.app, or nil when this process is
    /// not `Gate425.app/Contents/MacOS/gate425`.
    static func enclosingAppInfo() -> [String: Any]? {
        guard let app = BundleLocation.appBundleURL(executable: BundleLocation.embeddedExecutableURL()) else {
            return nil
        }
        return NSDictionary(contentsOf: app.appendingPathComponent("Contents/Info.plist")) as? [String: Any]
    }
}
