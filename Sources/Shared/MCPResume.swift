import Foundation

/// Resume hand-off when `gate425 mcp` re-execs after its on-disk binary was replaced
/// (`make local` / `mac-release`). Peer check stays strict; the new process maps the new file.
///
/// Env: `GATE425_MCP_RESUME` = base64 of `{"v":1,"clientName":…,"line":…}`.
enum MCPResume {
    static let envKey = "GATE425_MCP_RESUME"

    /// The copy of `gate425` in the same directory, signed `app-sandbox` + `inherit`, and the
    /// only image the running process execs into (#556). `gate425` itself asks for a sandbox
    /// profile at start: over an already applied, different one that traps before `main`.
    static let resumeImageName = "gate425-resume"

    static func resumeImagePath(launchPath: String) -> String {
        URL(fileURLWithPath: launchPath)
            .deletingLastPathComponent()
            .appendingPathComponent(resumeImageName, isDirectory: false)
            .path(percentEncoded: false)
    }

    /// On-disk identity of the running executable at a point in time.
    struct Identity: Equatable, Sendable {
        let path: String
        let device: UInt64
        let inode: UInt64
    }

    /// Pending request plus the only MCP session field that survives across re-exec.
    struct Payload: Equatable, Sendable {
        var clientName: String?
        var line: String
    }

    enum Decision: Equatable, Sendable {
        case reexec
        case stay
    }

    /// Base64 of sorted-key JSON. `nil` only if encoding somehow fails.
    static func encode(_ payload: Payload) -> String? {
        var object: [String: Any] = [
            "v": 1,
            "line": payload.line,
        ]
        if let name = payload.clientName {
            object["clientName"] = name
        } else {
            object["clientName"] = NSNull()
        }
        guard JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(
                  withJSONObject: object,
                  options: [.sortedKeys, .withoutEscapingSlashes]
              )
        else { return nil }
        return data.base64EncodedString()
    }

    /// `nil` on any malformed or unsupported payload.
    static func decode(_ encoded: String) -> Payload? {
        guard let data = Data(base64Encoded: encoded),
              let parsed = try? JSONSerialization.jsonObject(with: data),
              let object = parsed as? [String: Any],
              let version = object["v"] as? Int, version == 1,
              let line = object["line"] as? String
        else { return nil }

        let rawName: String?
        if object["clientName"] == nil || object["clientName"] is NSNull {
            rawName = nil
        } else if let name = object["clientName"] as? String {
            rawName = name
        } else {
            return nil
        }
        return Payload(clientName: cappedClientName(rawName), line: line)
    }

    /// Same 64-character cap as `Gate425MCPSession.clientName(fromInitializeParams:)`.
    static func cappedClientName(_ name: String?) -> String? {
        guard let name else { return nil }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        return String(trimmed.prefix(Gate425MCPSession.maxClientNameLength))
    }

    /// Re-exec only when the path still exists and `(st_dev, st_ino)` differ from launch.
    static func decide(launch: Identity, current: Identity?) -> Decision {
        guard let current else { return .stay }
        if current.device != launch.device || current.inode != launch.inode {
            return .reexec
        }
        return .stay
    }
}
