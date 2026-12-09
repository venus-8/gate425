import Darwin
import Foundation

/// Darwin side of MCP binary-swap recovery: resolve/stat the running executable and re-exec.
enum MCPReexecSupport {
    /// Absolute real path of this process's executable, or `nil` if resolution fails.
    ///
    /// Uses the same `proc_pidpath` path as `BundleLocation.embeddedExecutableURL` (kernel path
    /// of the running image), then `realpath` so a replaced file at that path is what we `stat`.
    static func executablePath() -> String? {
        let raw = BundleLocation.embeddedExecutableURL().path
        var resolved = [CChar](repeating: 0, count: Int(PATH_MAX))
        let ok = raw.withCString { realpath($0, &resolved) != nil }
        guard ok else { return nil }
        return String(
            decoding: resolved.prefix(while: { $0 != 0 }).map(UInt8.init(bitPattern:)),
            as: UTF8.self
        )
    }

    /// `stat` of `path` as an MCPResume identity, or `nil` if the file is missing / unreadable.
    static func identity(at path: String) -> MCPResume.Identity? {
        var info = stat()
        guard path.withCString({ stat($0, &info) }) == 0 else { return nil }
        return MCPResume.Identity(
            path: path,
            device: UInt64(info.st_dev),
            inode: UInt64(info.st_ino)
        )
    }

    /// Launch identity: resolve path then `stat`. `nil` when either step fails (never re-exec).
    static func launchIdentity() -> MCPResume.Identity? {
        guard let path = executablePath() else { return nil }
        return identity(at: path)
    }

    /// Replace this process with `path mcp`, keeping the environment except the resume var set here.
    /// Returns the `errno` from a failed `execv` (or `ENOMEM` if argv could not be built). On
    /// success the process image is gone and this never returns.
    @discardableResult
    static func reexec(path: String, resumeEncoded: String) -> Int32 {
        setenv(MCPResume.envKey, resumeEncoded, 1)
        let pathDup = strdup(path)
        let mcpDup = strdup("mcp")
        guard let pathDup, let mcpDup else {
            if let pathDup { free(pathDup) }
            if let mcpDup { free(mcpDup) }
            unsetenv(MCPResume.envKey)
            return ENOMEM
        }
        var argv: [UnsafeMutablePointer<CChar>?] = [pathDup, mcpDup, nil]
        execv(pathDup, &argv)
        let saved = errno
        free(pathDup)
        free(mcpDup)
        unsetenv(MCPResume.envKey)
        return saved
    }
}
