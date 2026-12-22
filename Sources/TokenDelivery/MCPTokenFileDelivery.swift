import Darwin
import Foundation

/// Writes minted tokens so the tool result never carries the secret into the model context.
/// Runs in Gate425.app: the sandbox lets it write into the folder the person chose.
///
/// Layout: `<chosen folder>/gate425-tokens/<epoch>-<fingerprint>.{token,gitconfig,curl,kubeconfig}`.
/// The folder is outside every app container, so the agent host (same uid, not sandboxed) can
/// read it. Directory mode 0700, files 0600. A `.gitignore` of `*` keeps the directory out of a
/// repository when the chosen folder is one. Expired files (epoch prefix in the past) are purged
/// at launch, on a timer and on every file delivery.
struct MCPTokenFileDelivery {
    let root: URL
    private let currentUID: () -> uid_t

    private static let extensions = ["token", "gitconfig", "curl", "kubeconfig"]

    init(root: URL, currentUID: @escaping () -> uid_t = { getuid() }) {
        self.root = root
        self.currentUID = currentUID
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
    /// Refuses a path that exists with other mode bits or another owner. The parent (the chosen
    /// folder) is never created.
    func ensureDirectory() throws {
        try ensureDirectory { Self.mintedButUndeliverable($0) }
    }

    /// The same check before a mint, so the refusal says no token exists. An existing directory
    /// passes it on a read-only or full volume, so a probe file is written and removed too.
    func prepare() throws {
        try ensureDirectory { Self.folderUnusable($0) }
        if let error = probeWrite() {
            throw AgentCallError(AgentWireError(
                code: .deliveryFailed,
                message: Self.folderUnusable(
                    "could not write a file in the token directory (\(String(cString: strerror(error))))"
                )
            ))
        }
    }

    /// Creates, fills and unlinks one file. Returns the `errno` of a failure. The name is a
    /// staging name with epoch 0: one left by a crash goes with the next purge.
    private func probeWrite() -> Int32? {
        let directory = open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        guard directory >= 0 else { return errno }
        defer { Darwin.close(directory) }
        let name = "0-staging-\(UUID().uuidString).tmp"
        let fd = openat(directory, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { return errno }
        defer {
            Darwin.close(fd)
            unlinkat(directory, name, 0)
        }
        // About the size of one delivery: an empty file can be created on a full volume.
        let block = [UInt8](repeating: 0, count: 16 * 1024)
        let written = block.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
        guard written == block.count else { return written < 0 ? errno : ENOSPC }
        return fsync(fd) == 0 ? nil : errno
    }

    private func ensureDirectory(_ message: (String) -> String) throws(AgentCallError) {
        func failure(_ detail: String) -> AgentCallError {
            AgentCallError(AgentWireError(code: .deliveryFailed, message: message(detail)))
        }
        var info = stat()
        if lstat(root.path, &info) != 0 {
            let inspectError = errno
            guard inspectError == ENOENT else {
                throw failure("could not inspect token directory (\(String(cString: strerror(inspectError)))).")
            }
            if mkdir(root.path, 0o700) != 0 {
                let createError = errno
                // EEXIST is a lost race: re-lstat and apply the same checks (symlink → refuse).
                guard createError == EEXIST else {
                    throw failure("could not create token directory (\(String(cString: strerror(createError)))).")
                }
            } else if chmod(root.path, 0o700) != 0 {
                // umask can leave a looser mode; force 0700.
                let modeError = errno
                throw failure("could not set token directory mode 0700 (\(String(cString: strerror(modeError)))).")
            }
            guard lstat(root.path, &info) == 0 else {
                let e = errno
                throw failure("could not inspect token directory (\(String(cString: strerror(e)))).")
            }
        }
        if let detail = invalidRootDetail(info) {
            throw failure(detail)
        }
        if let error = writeIgnoreFile() {
            throw failure("could not write .gitignore in the token directory (\(String(cString: strerror(error)))).")
        }
    }

    /// Creates `.gitignore` when the directory has none; an existing one is never touched.
    /// Returns the `errno` of a failure.
    private func writeIgnoreFile() -> Int32? {
        let directory = open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        guard directory >= 0 else { return errno }
        defer { Darwin.close(directory) }
        let fd = openat(directory, ".gitignore", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { return errno == EEXIST ? nil : errno }
        defer { Darwin.close(fd) }
        let body = Array("*\n".utf8)
        let written = body.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
        guard written == body.count else {
            let error = written < 0 ? errno : EIO
            // A half-written file would be kept by every later call: remove it.
            unlinkat(directory, ".gitignore", 0)
            return error
        }
        return nil
    }

    /// Why an existing root is refused: it must be a real directory (not a symlink), mode 0700,
    /// our uid. Nil when it passes.
    private func invalidRootDetail(_ info: stat) -> String? {
        guard (info.st_mode & S_IFMT) == S_IFDIR else {
            return "token directory path exists and is not a directory (\(root.path))."
        }
        let mode = info.st_mode & 0o777
        guard mode == 0o700 else {
            return "token directory must be mode 0700 (found \(String(mode, radix: 8)))."
        }
        guard info.st_uid == currentUID() else {
            return "token directory is owned by another user."
        }
        return nil
    }

    /// Deletes gate425's own files whose epoch prefix (seconds) is strictly before `now`.
    /// Every other file is left alone. Missing directory is a no-op.
    func purgeExpired(now: Date) {
        let cutoff = now.timeIntervalSince1970
        remove { $0 < cutoff }
    }

    /// Deletes every file gate425 wrote here, expired or not.
    func removeAll() {
        remove { _ in true }
    }

    /// Epoch prefix of a name gate425 writes (`<epoch>-<fingerprint>.<ext>` or the staging file
    /// `<epoch>-staging-<uuid>.tmp`); nil for any other name.
    static func ownFileEpoch(_ name: String) -> TimeInterval? {
        guard let match = name.wholeMatch(
            of: /([0-9]+)-(?:[0-9a-f]{12}\.([a-z]+)|staging-[0-9A-F-]{36}\.tmp)/
        ) else { return nil }
        if let ext = match.2, !extensions.contains(String(ext)) { return nil }
        return TimeInterval(match.1)
    }

    /// Unlinks matching regular files relative to the directory itself: a symlink at the root
    /// is not followed, and nothing is removed recursively.
    private func remove(where expired: (TimeInterval) -> Bool) {
        let directory = open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
        guard directory >= 0 else { return }
        defer { Darwin.close(directory) }
        var info = stat()
        guard fstat(directory, &info) == 0, info.st_uid == currentUID(),
              let names = try? FileManager.default.contentsOfDirectory(atPath: root.path)
        else { return }
        for name in names {
            guard let epoch = Self.ownFileEpoch(name), expired(epoch) else { continue }
            var entry = stat()
            guard fstatat(directory, name, &entry, AT_SYMLINK_NOFOLLOW) == 0,
                  (entry.st_mode & S_IFMT) == S_IFREG
            else { continue }
            unlinkat(directory, name, 0)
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
                "git": .string("git -c include.path=\(Self.shellQuoted(gitURL.path)) <git args>"),
                "gh": .string("GH_TOKEN=\"$(cat \(Self.shellQuoted(paths.tokenFile.path)))\" gh <args>"),
                "curl": .string("curl -H @\(Self.shellQuoted(curlURL.path)) <url>"),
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
            // Not `KUBECONFIG=`: that is a `:`-separated list, and a chosen path may hold one.
            "kubectl": .string("kubectl --kubeconfig \(Self.shellQuoted(path.path)) …"),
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

    /// One POSIX shell word: the chosen folder may hold spaces or quotes.
    static func shellQuoted(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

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
        message += "Call again with delivery=inline, or check the token folder in Gate425 Settings › MCP."
        return message
    }

    /// Refusal before the mint: the chosen folder cannot take the files.
    static func folderUnusable(_ detail: String) -> String {
        "The token folder cannot be used (\(detail.trimmingCharacters(in: CharacterSet(charactersIn: ".")))). "
            + "Check it or choose another in Gate425 Settings › MCP, or call again with delivery=inline. "
            + "No token was minted."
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
        if let detail = invalidRootDetail(info) {
            throw AgentCallError(AgentWireError(
                code: .deliveryFailed,
                message: Self.mintedButUndeliverable(detail)
            ))
        }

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
