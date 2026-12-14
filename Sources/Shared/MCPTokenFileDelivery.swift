import Darwin
import Foundation

/// How MCP `github_token`, `infisical_token`, and `kubernetes_token` return the minted token
/// Wire/CLI stay unchanged.
enum MCPTokenDelivery: String, Sendable {
    /// Today's reply: JSON includes `token`.
    case inline
    /// Token and helper fragments on disk; reply carries paths only.
    case file
}

/// Writes minted installation tokens under a private directory so the MCP tool result
/// never carries the secret into the model context.
///
/// Layout: `<real home>/Library/Caches/gate425-tokens/<epoch>-<fingerprint>.{token,gitconfig,curl,kubeconfig}`.
/// The root is outside the sandbox container on purpose: the agent host (same uid, not sandboxed)
/// gets `Operation not permitted` inside another app's container. The sandboxed `gate425`
/// tool reaches it through the `home-relative-path.read-write` exception in `Gate425CLI.entitlements`;
/// the two must name the same path.
/// Directory mode 0700, files 0600. Expired files (epoch prefix in the past) are purged on MCP
/// start and on every token tool call (`github_token`, `infisical_token`, `kubernetes_token`).
struct MCPTokenFileDelivery {
    let root: URL
    private let fileManager: FileManager
    private let currentUID: () -> uid_t

    /// Home-relative path of the root; mirrored in `Gate425CLI.entitlements`.
    static let homeRelativeRoot = "Library/Caches/gate425-tokens"

    /// Default root: `<real home>/Library/Caches/gate425-tokens/`.
    init(
        root: URL? = nil,
        fileManager: FileManager = .default,
        currentUID: @escaping () -> uid_t = { getuid() }
    ) {
        self.fileManager = fileManager
        self.currentUID = currentUID
        self.root = root ?? Self.defaultRoot()
    }

    /// Real home from the user database. `NSHomeDirectory()` and
    /// `FileManager.homeDirectoryForCurrentUser` return the sandbox container inside the
    /// sandboxed tool, which the agent cannot read.
    static func realHomeDirectory() -> URL {
        if let entry = getpwuid(getuid()), let dir = entry.pointee.pw_dir {
            return URL(fileURLWithPath: String(cString: dir), isDirectory: true)
        }
        return URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
    }

    static func defaultRoot() -> URL {
        realHomeDirectory().appendingPathComponent(homeRelativeRoot, isDirectory: true)
    }

    struct Paths: Equatable, Sendable {
        let tokenFile: URL
        /// Nil when helpers were not written (`infisical_token` writes only `.token`).
        let gitConfigFile: URL?
        /// Nil when helpers were not written (`infisical_token` writes only `.token`).
        let curlHeaderFile: URL?
    }

    /// Ensures `root` exists as a 0700 directory owned by this process. Uses `lstat` so a
    /// symlink at the root is refused (same rule as `UnixSocketAgentServer.prepareDirectory`).
    /// Refuses a path that exists with other mode bits or another owner.
    func ensureDirectory() throws {
        var info = stat()
        if lstat(root.path, &info) == 0 {
            try validateExistingRoot(info)
            return
        }
        let inspectError = errno
        guard inspectError == ENOENT else {
            throw AgentCallError(AgentWireError(
                code: .deliveryFailed,
                message: Self.mintedButUndeliverable(
                    "could not inspect token directory (\(String(cString: strerror(inspectError))))."
                )
            ))
        }
        do {
            let parent = root.deletingLastPathComponent()
            if parent.path != root.path, parent.path != "/" {
                try fileManager.createDirectory(
                    at: parent,
                    withIntermediateDirectories: true,
                    attributes: nil
                )
            }
            if mkdir(root.path, 0o700) != 0 {
                let createError = errno
                if createError == EEXIST {
                    // Lost the race: re-lstat and apply the same checks (symlink → refuse).
                    var raced = stat()
                    guard lstat(root.path, &raced) == 0 else {
                        let e = errno
                        throw AgentCallError(AgentWireError(
                            code: .deliveryFailed,
                            message: Self.mintedButUndeliverable(
                                "could not inspect token directory (\(String(cString: strerror(e))))."
                            )
                        ))
                    }
                    try validateExistingRoot(raced)
                    return
                }
                throw AgentCallError(AgentWireError(
                    code: .deliveryFailed,
                    message: Self.mintedButUndeliverable(
                        "could not create token directory (\(String(cString: strerror(createError))))."
                    )
                ))
            }
            // umask can leave a looser mode; force 0700.
            if chmod(root.path, 0o700) != 0 {
                let e = errno
                throw AgentCallError(AgentWireError(
                    code: .deliveryFailed,
                    message: Self.mintedButUndeliverable(
                        "could not set token directory mode 0700 (\(String(cString: strerror(e))))."
                    )
                ))
            }
        } catch let error as AgentCallError {
            throw error
        } catch {
            throw AgentCallError(AgentWireError(
                code: .deliveryFailed,
                message: Self.mintedButUndeliverable(
                    "could not create token directory (\(error.localizedDescription))."
                )
            ))
        }
    }

    /// `lstat` result for an existing root: real directory (not a symlink), mode 0700, our uid.
    private func validateExistingRoot(_ info: stat) throws {
        guard (info.st_mode & S_IFMT) == S_IFDIR else {
            throw AgentCallError(AgentWireError(
                code: .deliveryFailed,
                message: Self.mintedButUndeliverable(
                    "token directory path exists and is not a directory (\(root.path))."
                )
            ))
        }
        let mode = info.st_mode & 0o777
        guard mode == 0o700 else {
            throw AgentCallError(AgentWireError(
                code: .deliveryFailed,
                message: Self.mintedButUndeliverable(
                    "token directory must be mode 0700 (found \(String(mode, radix: 8)))."
                )
            ))
        }
        guard info.st_uid == currentUID() else {
            throw AgentCallError(AgentWireError(
                code: .deliveryFailed,
                message: Self.mintedButUndeliverable(
                    "token directory is owned by another user."
                )
            ))
        }
    }

    /// Deletes files in `root` whose name starts with an epoch (seconds) that is strictly before
    /// `now`. Unknown names are left alone. Missing directory is a no-op.
    func purgeExpired(now: Date) {
        var isDirectory: ObjCBool = false
        guard fileManager.fileExists(atPath: root.path, isDirectory: &isDirectory),
              isDirectory.boolValue
        else { return }
        let cutoff = now.timeIntervalSince1970
        guard let items = try? fileManager.contentsOfDirectory(
            at: root,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ) else { return }
        for url in items {
            let name = url.lastPathComponent
            guard let dash = name.firstIndex(of: "-"),
                  let epoch = TimeInterval(name[..<dash]),
                  epoch < cutoff
            else { continue }
            try? fileManager.removeItem(at: url)
        }
    }

    /// Writes the token file and, when `includeHelpers` is true (GitHub), the gitconfig and curl
    /// fragments. Infisical passes false: only `.token`.
    func write(token: String, expiresAt: Date, fingerprint: String, includeHelpers: Bool = true) throws -> Paths {
        try ensureDirectory()
        let epoch = Int(expiresAt.timeIntervalSince1970)
        let base = "\(epoch)-\(fingerprint)"
        let tokenURL = root.appendingPathComponent("\(base).token")
        let gitURL = includeHelpers ? root.appendingPathComponent("\(base).gitconfig") : nil
        let curlURL = includeHelpers ? root.appendingPathComponent("\(base).curl") : nil
        do {
            try writeAtomically(Data(token.utf8), to: tokenURL, expiryEpoch: epoch)
            if let gitURL {
                try writeAtomically(Data(Self.gitConfigContents(token: token).utf8), to: gitURL, expiryEpoch: epoch)
            }
            if let curlURL {
                try writeAtomically(Data(Self.curlHeaderContents(token: token).utf8), to: curlURL, expiryEpoch: epoch)
            }
        } catch let error as AgentCallError {
            throw error
        } catch {
            throw AgentCallError(AgentWireError(
                code: .deliveryFailed,
                message: Self.mintedButUndeliverable(
                    "could not write token files (\(error.localizedDescription))."
                )
            ))
        }
        return Paths(tokenFile: tokenURL, gitConfigFile: gitURL, curlHeaderFile: curlURL)
    }

    /// Successful channel result → file-delivery JSON (no `token`). Fails with `delivery_failed`
    /// when the shape is wrong or the write fails; the mint already happened.
    /// `includeHelpers` false omits gitconfig, curl, and `usage`.
    func deliverFileReply(from result: AgentJSON, now: Date, includeHelpers: Bool = true) throws -> AgentJSON {
        purgeExpired(now: now)
        let op = includeHelpers ? "github_token" : "infisical_token"
        var parsed = try Self.parseMintedTokenReply(result, op: op, extraSentence: nil)
        let fingerprint = TokenFingerprint.of(parsed.token)
        let paths = try write(
            token: parsed.token,
            expiresAt: parsed.expiresAt,
            fingerprint: fingerprint,
            includeHelpers: includeHelpers
        )
        parsed.object.removeValue(forKey: "token")
        parsed.object["token_file"] = .string(paths.tokenFile.path)
        if includeHelpers, let gitURL = paths.gitConfigFile, let curlURL = paths.curlHeaderFile {
            parsed.object["git_config_file"] = .string(gitURL.path)
            parsed.object["curl_header_file"] = .string(curlURL.path)
            parsed.object["usage"] = .object([
                "git": .string("git -c include.path=\(gitURL.path) <git args>"),
                "gh": .string("GH_TOKEN=\"$(cat \(paths.tokenFile.path))\" gh <args>"),
                "curl": .string("curl -H @\(curlURL.path) <url>"),
            ])
        }
        return try Self.leakCheckedReply(AgentJSON.object(parsed.object), token: parsed.token, extraSentence: nil)
    }

    /// `kubernetes_token` file delivery: one kubeconfig, reply `kubeconfig_file` + `usage`,
    /// no `token`. Purges expired files first. Mint already happened.
    func deliverKubernetesKubeconfigReply(from result: AgentJSON, now: Date) throws -> AgentJSON {
        purgeExpired(now: now)
        let extra = Self.kubernetesUndeliverableSentence
        var parsed = try Self.parseMintedTokenReply(result, op: "kubernetes_token", extraSentence: extra)
        guard case .string(let server) = parsed.object["server"], !server.isEmpty,
              case .string(let caData) = parsed.object["ca_data"], !caData.isEmpty,
              case .string(let context) = parsed.object["context"], !context.isEmpty
        else {
            throw AgentCallError(AgentWireError(
                code: .deliveryFailed,
                message: Self.mintedButUndeliverable(
                    "kubernetes_token result was missing server, ca_data, or context.",
                    extraSentence: extra
                )
            ))
        }
        let fingerprint = TokenFingerprint.of(parsed.token)
        let path: URL
        do {
            path = try writeKubeconfig(
                server: server,
                caData: caData,
                token: parsed.token,
                context: context,
                expiresAt: parsed.expiresAt,
                fingerprint: fingerprint
            )
        } catch let error as AgentCallError {
            throw error
        } catch {
            throw AgentCallError(AgentWireError(
                code: .deliveryFailed,
                message: Self.mintedButUndeliverable(
                    "could not write kubeconfig (\(error.localizedDescription)).",
                    extraSentence: extra
                )
            ))
        }
        parsed.object.removeValue(forKey: "token")
        parsed.object.removeValue(forKey: "server")
        parsed.object.removeValue(forKey: "ca_data")
        parsed.object.removeValue(forKey: "context")
        parsed.object["kubeconfig_file"] = .string(path.path)
        parsed.object["usage"] = .object([
            "kubectl": .string("KUBECONFIG=\(path.path) kubectl …"),
        ])
        return try Self.leakCheckedReply(
            AgentJSON.object(parsed.object),
            token: parsed.token,
            extraSentence: extra
        )
    }

    /// One-context kubeconfig: server, CA, short bearer token, context named the alias,
    /// `current-context` set. Suffix `<epoch>-<fingerprint>.kubeconfig`, mode 0600.
    func writeKubeconfig(
        server: String,
        caData: String,
        token: String,
        context: String,
        expiresAt: Date,
        fingerprint: String
    ) throws -> URL {
        try ensureDirectory()
        let epoch = Int(expiresAt.timeIntervalSince1970)
        let url = root.appendingPathComponent("\(epoch)-\(fingerprint).kubeconfig")
        let body = Self.kubeconfigContents(
            server: server,
            caData: caData,
            token: token,
            context: context
        )
        try writeAtomically(Data(body.utf8), to: url, expiryEpoch: epoch)
        return url
    }

    // MARK: - Contents

    /// Single-context kubeconfig for `delivery=file`. Emitted as JSON so aliases with
    /// `:`, `#`, `@`, or `[]` stay one scalar (kubectl accepts JSON kubeconfigs). Slashes are
    /// not escaped: kubectl's YAML reader rejects `\/`. No client cert, no master token.
    static func kubeconfigContents(
        server: String,
        caData: String,
        token: String,
        context: String
    ) -> String {
        let object: [String: Any] = [
            "apiVersion": "v1",
            "kind": "Config",
            "clusters": [
                [
                    "name": context,
                    "cluster": [
                        "server": server,
                        "certificate-authority-data": caData,
                    ],
                ],
            ],
            "users": [
                [
                    "name": context,
                    "user": [
                        "token": token,
                    ],
                ],
            ],
            "contexts": [
                [
                    "name": context,
                    "context": [
                        "cluster": context,
                        "user": context,
                    ],
                ],
            ],
            "current-context": context,
        ]
        let data = try! JSONSerialization.data(
            withJSONObject: object,
            options: [.sortedKeys, .withoutEscapingSlashes]
        )
        return String(decoding: data, as: UTF8.self) + "\n"
    }

    /// Git config fragment for `git -c include.path=…`.
    static func gitConfigContents(token: String) -> String {
        let basic = Data("x-access-token:\(token)".utf8).base64EncodedString()
        return """
        [http "https://github.com/"]
        \textraheader = AUTHORIZATION: basic \(basic)
        """
    }

    /// One-line curl header file for `curl -H @…`.
    static func curlHeaderContents(token: String) -> String {
        "Authorization: Bearer \(token)\n"
    }

    /// True when `text` holds the token, any 8+ character substring of it, or its base64 forms.
    static func replyContainsTokenMaterial(_ text: String, token: String) -> Bool {
        if text.contains(token) { return true }
        if token.count >= 8 {
            var index = token.startIndex
            while token.distance(from: index, to: token.endIndex) >= 8 {
                let end = token.index(index, offsetBy: 8)
                if text.contains(token[index..<end]) { return true }
                index = token.index(after: index)
            }
        }
        let tokenB64 = Data(token.utf8).base64EncodedString()
        if text.contains(tokenB64) { return true }
        let authB64 = Data("x-access-token:\(token)".utf8).base64EncodedString()
        if text.contains(authB64) { return true }
        return false
    }

    static func parseExpiresAt(_ raw: String) -> Date? {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = formatter.date(from: raw) { return date }
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.date(from: raw)
    }

    /// File-delivery failure after mint. `extraSentence` is an optional middle clause (Kubernetes
    /// names that a ServiceAccount token cannot be revoked).
    static func mintedButUndeliverable(_ detail: String, extraSentence: String? = nil) -> String {
        var message = "The token was minted but could not be written to disk (\(detail)) "
        if let extraSentence, !extraSentence.isEmpty {
            message += extraSentence
            if !extraSentence.hasSuffix(" ") { message += " " }
        }
        message += "Call again with delivery=inline, or fix the token directory permissions."
        return message
    }

    static let kubernetesUndeliverableSentence =
        "A Kubernetes ServiceAccount token cannot be revoked."

    /// Shared parse of a successful mint result: non-empty `token` + `expires_at`.
    private static func parseMintedTokenReply(
        _ result: AgentJSON,
        op: String,
        extraSentence: String?
    ) throws -> (object: [String: AgentJSON], token: String, expiresAt: Date) {
        guard case .object(let object) = result,
              case .string(let token) = object["token"],
              !token.isEmpty
        else {
            throw AgentCallError(AgentWireError(
                code: .deliveryFailed,
                message: mintedButUndeliverable("\(op) result had no token.", extraSentence: extraSentence)
            ))
        }
        guard case .string(let raw) = object["expires_at"],
              let expiresAt = parseExpiresAt(raw)
        else {
            throw AgentCallError(AgentWireError(
                code: .deliveryFailed,
                message: mintedButUndeliverable(
                    "\(op) result had no expires_at.",
                    extraSentence: extraSentence
                )
            ))
        }
        return (object, token, expiresAt)
    }

    /// One leak check for every file-delivery reply shape.
    private static func leakCheckedReply(
        _ rewritten: AgentJSON,
        token: String,
        extraSentence: String?
    ) throws -> AgentJSON {
        let encoded = try AgentJSONCoding.encode(rewritten)
        let text = String(decoding: encoded, as: UTF8.self)
        if replyContainsTokenMaterial(text, token: token) {
            throw AgentCallError(AgentWireError(
                code: .deliveryFailed,
                message: mintedButUndeliverable(
                    "file delivery reply would still expose the token.",
                    extraSentence: extraSentence
                )
            ))
        }
        return rewritten
    }

    // MARK: - Private

    /// Publishes a complete private file with one rename. A destination symlink is replaced
    /// without following it.
    private func writeAtomically(_ data: Data, to url: URL, expiryEpoch: Int) throws {
        let directory = open(url.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        guard directory >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        defer { Darwin.close(directory) }
        // Keep creation, publication and cleanup in the same validated directory.
        var info = stat()
        guard fstat(directory, &info) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        try validateExistingRoot(info)

        // The expiry sweep also removes staging files abandoned by an interrupted process.
        let temporaryName = "\(expiryEpoch)-staging-\(UUID().uuidString).tmp"
        let fd = openat(directory, temporaryName, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        var published = false
        defer {
            Darwin.close(fd)
            if !published {
                unlinkat(directory, temporaryName, 0)
            }
        }

        try data.withUnsafeBytes { rawBuffer in
            guard let base = rawBuffer.baseAddress else { return }
            var written = 0
            let total = rawBuffer.count
            while written < total {
                let n = Darwin.write(fd, base.advanced(by: written), total - written)
                if n < 0 {
                    let e = errno
                    if e == EINTR { continue }
                    throw POSIXError(POSIXErrorCode(rawValue: e) ?? .EIO)
                }
                guard n > 0 else { throw POSIXError(.EIO) }
                written += n
            }
        }
        guard fchmod(fd, 0o600) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        guard renameat(directory, temporaryName, directory, url.lastPathComponent) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        published = true
    }
}
