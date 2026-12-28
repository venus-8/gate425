import Foundation
import Testing
@testable import Gate425

@Suite
struct MCPTokenFileDeliveryTests {
    /// Fixed fake installation token long enough for the 8-char substring rule.
    private static let fakeToken = "ghs_FIXEDFAKETOKEN115ABCDEFGH"
    private static let expiresAt = Date(timeIntervalSince1970: 4_102_444_800) // 2100-01-01T00:00:00Z

    @Test func directoryIs0700AndFilesAre0600() throws {
        let root = Self.tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let delivery = MCPTokenFileDelivery(root: root)
        try delivery.ensureDirectory()
        let dirMode = try Self.posixMode(at: root)
        #expect(dirMode == 0o700)

        let paths = try delivery.write(
            token: Self.fakeToken,
            expiresAt: Self.expiresAt,
            fingerprint: TokenFingerprint.of(Self.fakeToken)
        )
        #expect(try Self.posixMode(at: paths.tokenFile) == 0o600)
        let gitFile = try #require(paths.gitConfigFile)
        let curlFile = try #require(paths.curlHeaderFile)
        #expect(try Self.posixMode(at: gitFile) == 0o600)
        #expect(try Self.posixMode(at: curlFile) == 0o600)
    }

    @Test func fileContentsMatchFixedFakeToken() throws {
        let root = Self.tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let delivery = MCPTokenFileDelivery(root: root)
        let paths = try delivery.write(
            token: Self.fakeToken,
            expiresAt: Self.expiresAt,
            fingerprint: TokenFingerprint.of(Self.fakeToken)
        )
        let tokenBytes = try Data(contentsOf: paths.tokenFile)
        #expect(tokenBytes == Data(Self.fakeToken.utf8))
        #expect(!tokenBytes.contains(UInt8(ascii: "\n")))

        let gitFile = try #require(paths.gitConfigFile)
        let curlFile = try #require(paths.curlHeaderFile)
        let gitText = try String(contentsOf: gitFile, encoding: .utf8)
        #expect(gitText == MCPTokenFileDelivery.gitConfigContents(token: Self.fakeToken))
        #expect(gitText.contains("AUTHORIZATION: basic "))
        #expect(gitText.contains(Data("x-access-token:\(Self.fakeToken)".utf8).base64EncodedString()))

        let curlText = try String(contentsOf: curlFile, encoding: .utf8)
        #expect(curlText == "Authorization: Bearer \(Self.fakeToken)\n")
    }

    @Test func concurrentReplacementsPublishCompleteTokenFiles() async throws {
        let root = Self.tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let oldToken = String(repeating: "A", count: 32_768)
        let newToken = String(repeating: "B", count: 65_536)
        // Force both synthetic payloads to use the same path.
        let fingerprint = "synthetic"
        let path = try MCPTokenFileDelivery(root: root).write(
            token: oldToken,
            expiresAt: Self.expiresAt,
            fingerprint: fingerprint,
            includeHelpers: false
        ).tokenFile

        async let firstWriter = Self.replaceRepeatedly(root: root, token: oldToken, fingerprint: fingerprint)
        async let secondWriter = Self.replaceRepeatedly(root: root, token: newToken, fingerprint: fingerprint)
        async let reader = Self.readRepeatedly(
            path: path,
            oldBytes: Data(oldToken.utf8),
            newBytes: Data(newToken.utf8)
        )
        let (firstErrors, secondErrors, reads) = await (firstWriter, secondWriter, reader)

        #expect(reads.failures == 0)
        #expect(reads.incomplete == 0)
        #expect(firstErrors + secondErrors == 0)
        #expect(try Self.posixMode(at: path) == 0o600)
        #expect(try Self.tokenNames(in: root) == [path.lastPathComponent])
    }

    @Test func failedPublicationLeavesDestinationAndRemovesStagingFile() throws {
        let root = Self.tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let delivery = MCPTokenFileDelivery(root: root)
        try delivery.ensureDirectory()
        let fingerprint = TokenFingerprint.of(Self.fakeToken)
        let name = "\(Int(Self.expiresAt.timeIntervalSince1970))-\(fingerprint).token"
        let destination = root.appendingPathComponent(name, isDirectory: true)
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: false)
        let marker = destination.appendingPathComponent("marker")
        let markerBytes = Data("existing".utf8)
        try markerBytes.write(to: marker)

        #expect(throws: AgentCallError.self) {
            try delivery.write(
                token: Self.fakeToken,
                expiresAt: Self.expiresAt,
                fingerprint: fingerprint,
                includeHelpers: false
            )
        }
        #expect(try Data(contentsOf: marker) == markerBytes)
        #expect(try Self.tokenNames(in: root) == [name])
    }

    @Test func replacementDoesNotFollowDestinationSymlink() throws {
        let parent = Self.tempRoot()
        defer { try? FileManager.default.removeItem(at: parent) }
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        let root = parent.appendingPathComponent("delivery", isDirectory: true)
        let delivery = MCPTokenFileDelivery(root: root)
        try delivery.ensureDirectory()
        let target = parent.appendingPathComponent("target")
        let targetBytes = Data("existing".utf8)
        try targetBytes.write(to: target)
        let fingerprint = TokenFingerprint.of(Self.fakeToken)
        let name = "\(Int(Self.expiresAt.timeIntervalSince1970))-\(fingerprint).token"
        let destination = root.appendingPathComponent(name)
        try FileManager.default.createSymbolicLink(at: destination, withDestinationURL: target)

        let path = try delivery.write(
            token: Self.fakeToken,
            expiresAt: Self.expiresAt,
            fingerprint: fingerprint,
            includeHelpers: false
        ).tokenFile
        #expect(path == destination)
        #expect(try Data(contentsOf: target) == targetBytes)
        #expect(try Data(contentsOf: path) == Data(Self.fakeToken.utf8))
        #expect(try Self.posixMode(at: path) == 0o600)
    }

    @Test func fileReplyHasNoTokenSubstring() throws {
        let root = Self.tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let delivery = MCPTokenFileDelivery(root: root)
        var result = Self.inlineResult(token: Self.fakeToken, expiresAt: Self.expiresAt)
        if case .object(var object) = result {
            object["cached"] = .bool(true)
            result = .object(object)
        }
        let rewritten = try delivery.deliverFileReply(from: result, now: Date(timeIntervalSince1970: 1_000))
        let text = String(decoding: try AgentJSONCoding.encode(rewritten), as: UTF8.self)
        #expect(!MCPTokenFileDelivery.replyContainsTokenMaterial(text, token: Self.fakeToken))
        #expect(!text.contains("\"token\""))
        guard case .object(let object) = rewritten else {
            Issue.record("expected object")
            return
        }
        #expect(object["token"] == nil)
        #expect(object["cached"] == .bool(true))
        #expect(object["token_file"] != nil)
        #expect(object["git_config_file"] != nil)
        #expect(object["curl_header_file"] != nil)
        #expect(object["usage"] != nil)
        if case .object(let usage) = object["usage"] {
            #expect(usage["git"] != nil)
            #expect(usage["curl"] != nil)
            if case .string(let gh) = usage["gh"] {
                #expect(gh.hasPrefix("GH_TOKEN=\"$(cat "))
                #expect(gh.contains(".token')"))
                #expect(gh.hasSuffix("\" gh <args>"))
            } else {
                Issue.record("usage.gh missing")
            }
        } else {
            Issue.record("usage not an object")
        }
        if case .string(let raw) = object["expires_at"] {
            #expect(raw.hasPrefix("2100-01-01T00:00:00"))
        } else {
            Issue.record("expires_at missing")
        }
    }

    @Test func infisicalFileDeliveryWritesOnlyTheTokenFile() throws {
        let root = Self.tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let token = "st.FIXEDFAKEINFISICALTOKENABCDEF"
        let delivery = MCPTokenFileDelivery(root: root)
        let paths = try delivery.write(
            token: token,
            expiresAt: Self.expiresAt,
            fingerprint: TokenFingerprint.of(token),
            includeHelpers: false
        )
        #expect(paths.gitConfigFile == nil)
        #expect(paths.curlHeaderFile == nil)
        let names = try Self.tokenNames(in: root)
        #expect(names == [paths.tokenFile.lastPathComponent])
        #expect(names[0].hasSuffix(".token"))

        let result = Self.inlineResult(token: token, expiresAt: Self.expiresAt)
        let rewritten = try delivery.deliverFileReply(
            from: result,
            now: Date(timeIntervalSince1970: 1_000),
            includeHelpers: false
        )
        let text = String(decoding: try AgentJSONCoding.encode(rewritten), as: UTF8.self)
        #expect(!MCPTokenFileDelivery.replyContainsTokenMaterial(text, token: token))
        #expect(!text.contains("\"token\""))
        guard case .object(let object) = rewritten else {
            Issue.record("expected object")
            return
        }
        #expect(object["token"] == nil)
        #expect(object["token_file"] != nil)
        #expect(object["git_config_file"] == nil)
        #expect(object["curl_header_file"] == nil)
        #expect(object["usage"] == nil)
    }

    @Test func kubernetesFileDeliveryWritesKubeconfigAndNoTokenInReply() throws {
        let root = Self.tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let token = "eyJfake.kubernetes.sa.FIXEDTOKENABCDEF"
        let caData = Data(KubernetesFixtures.caPEM.utf8).base64EncodedString()
        let delivery = MCPTokenFileDelivery(root: root)
        let result: AgentJSON = .object([
            "token": .string(token),
            "server": .string("https://k8s.example:6443"),
            "ca_data": .string(caData),
            "context": .string("prod"),
            "expires_at": .string(Self.expiresAt.formatted(.iso8601)),
            "grant_expires_at": .string("2100-01-01T04:00:00Z"),
            "cluster": .object([
                "id": .string("22222222-3333-4444-5555-666666666666"),
                "alias": .string("prod"),
            ]),
        ])
        let rewritten = try delivery.deliverKubernetesKubeconfigReply(
            from: result,
            now: Date(timeIntervalSince1970: 1_000)
        )
        let text = String(decoding: try AgentJSONCoding.encode(rewritten), as: UTF8.self)
        #expect(!MCPTokenFileDelivery.replyContainsTokenMaterial(text, token: token))
        #expect(!text.contains("\"token\""))
        for index in token.indices {
            let end = token.index(index, offsetBy: 8, limitedBy: token.endIndex) ?? token.endIndex
            guard token.distance(from: index, to: end) >= 8 else { break }
            #expect(!text.contains(String(token[index..<end])))
        }
        guard case .object(let object) = rewritten else {
            Issue.record("expected object")
            return
        }
        #expect(object["token"] == nil)
        #expect(object["server"] == nil)
        #expect(object["ca_data"] == nil)
        #expect(object["context"] == nil)
        guard case .string(let kubeconfigPath) = object["kubeconfig_file"] else {
            Issue.record("kubeconfig_file missing")
            return
        }
        #expect(kubeconfigPath.hasSuffix(".kubeconfig"))
        #expect(try Self.posixMode(at: URL(fileURLWithPath: kubeconfigPath)) == 0o600)
        if case .object(let usage) = object["usage"] {
            #expect(usage["kubectl"] != nil)
        } else {
            Issue.record("usage missing")
        }
        let names = try Self.tokenNames(in: root)
        #expect(names.count == 1)
        #expect(names[0].hasSuffix(".kubeconfig"))
    }

    @Test func kubeconfigRoundTripKeepsSpecialAliasScalars() throws {
        let root = Self.tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let token = "eyJfake.kubernetes.sa.SPECIALALIASROUNDTRIP01"
        let caData = Data(KubernetesFixtures.caPEM.utf8).base64EncodedString()
        let server = "https://k8s.example:6443"
        let alias = "prod: eu #1"
        let delivery = MCPTokenFileDelivery(root: root)
        let result: AgentJSON = .object([
            "token": .string(token),
            "server": .string(server),
            "ca_data": .string(caData),
            "context": .string(alias),
            "expires_at": .string(Self.expiresAt.formatted(.iso8601)),
            "grant_expires_at": .string("2100-01-01T04:00:00Z"),
            "cluster": .object([
                "id": .string("22222222-3333-4444-5555-666666666666"),
                "alias": .string(alias),
            ]),
        ])
        let rewritten = try delivery.deliverKubernetesKubeconfigReply(
            from: result,
            now: Date(timeIntervalSince1970: 1_000)
        )
        guard case .object(let object) = rewritten,
              case .string(let kubeconfigPath) = object["kubeconfig_file"]
        else {
            Issue.record("kubeconfig_file missing")
            return
        }
        let body = try Data(contentsOf: URL(fileURLWithPath: kubeconfigPath))
        let raw = String(decoding: body, as: UTF8.self)
        // kubectl reads a JSON kubeconfig with its YAML parser, which rejects `\/`.
        #expect(!raw.contains("\\/"))
        #expect(raw.contains(server))
        let json = try #require(JSONSerialization.jsonObject(with: body) as? [String: Any])
        #expect(json["apiVersion"] as? String == "v1")
        #expect(json["kind"] as? String == "Config")
        #expect(json["current-context"] as? String == alias)
        let clusters = try #require(json["clusters"] as? [[String: Any]])
        #expect(clusters.count == 1)
        #expect(clusters[0]["name"] as? String == alias)
        let cluster = try #require(clusters[0]["cluster"] as? [String: Any])
        #expect(cluster["server"] as? String == server)
        #expect(cluster["certificate-authority-data"] as? String == caData)
        let users = try #require(json["users"] as? [[String: Any]])
        #expect(users.count == 1)
        #expect(users[0]["name"] as? String == alias)
        let user = try #require(users[0]["user"] as? [String: Any])
        #expect(user["token"] as? String == token)
        let contexts = try #require(json["contexts"] as? [[String: Any]])
        #expect(contexts.count == 1)
        #expect(contexts[0]["name"] as? String == alias)
        let context = try #require(contexts[0]["context"] as? [String: Any])
        #expect(context["cluster"] as? String == alias)
        #expect(context["user"] as? String == alias)
        // Old YAML writer left `prod: eu #1` unquoted; JSON keeps one context name.
        #expect(!String(decoding: body, as: UTF8.self).contains("\n- name: \(alias)\n"))
    }

    @Test func purgeRemovesPastEpochFilesAndKeepsFutureOnes() throws {
        let root = Self.tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let delivery = MCPTokenFileDelivery(root: root)
        try delivery.ensureDirectory()
        let past = root.appendingPathComponent("1000-abcdefabcdef.token")
        let future = root.appendingPathComponent("9999999999-abcdefabcdef.token")
        let pastStaging = root.appendingPathComponent("1000-staging-\(UUID().uuidString).tmp")
        let futureStaging = root.appendingPathComponent("9999999999-staging-\(UUID().uuidString).tmp")
        try Data("past".utf8).write(to: past)
        try Data("future".utf8).write(to: future)
        try Data("past".utf8).write(to: pastStaging)
        try Data("future".utf8).write(to: futureStaging)
        delivery.purgeExpired(now: Date(timeIntervalSince1970: 2_000))
        #expect(!FileManager.default.fileExists(atPath: past.path))
        #expect(FileManager.default.fileExists(atPath: future.path))
        #expect(!FileManager.default.fileExists(atPath: pastStaging.path))
        #expect(FileManager.default.fileExists(atPath: futureStaging.path))
    }

    @Test func purgeLeavesEveryFileGate425DidNotWrite() throws {
        let root = Self.tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let delivery = MCPTokenFileDelivery(root: root)
        try delivery.ensureDirectory()
        let foreign = [
            "1000-notes.txt",
            "1000-notes.token",
            "1000-abcdefabcdef.pem",
            "1000-abcdefabcdef.token.bak",
            "1000-staging-notes.tmp",
            "notes.token",
            ".1000-abcdefabcdef.token",
        ]
        for name in foreign {
            try Data("mine".utf8).write(to: root.appendingPathComponent(name))
        }
        // A directory with one of gate425's names is never removed, recursively or not.
        let folder = root.appendingPathComponent("1000-abcdefabcdef.kubeconfig", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        try Data("mine".utf8).write(to: folder.appendingPathComponent("inside"))
        let ours = root.appendingPathComponent("1000-abcdefabcdef.curl")
        try Data("past".utf8).write(to: ours)

        delivery.purgeExpired(now: Date(timeIntervalSince1970: 2_000))
        delivery.removeAll()

        #expect(!FileManager.default.fileExists(atPath: ours.path))
        let left = try FileManager.default.contentsOfDirectory(atPath: root.path)
        #expect(Set(left) == Set(foreign + [folder.lastPathComponent, ".gitignore"]))
        #expect(FileManager.default.fileExists(atPath: folder.appendingPathComponent("inside").path))
    }

    @Test func purgeDoesNotFollowASymlinkedRoot() throws {
        let parent = Self.tempRoot()
        let target = parent.appendingPathComponent("target", isDirectory: true)
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: parent) }
        let kept = target.appendingPathComponent("1000-abcdefabcdef.token")
        try Data("past".utf8).write(to: kept)
        let link = parent.appendingPathComponent("link", isDirectory: true)
        try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: "target")

        MCPTokenFileDelivery(root: link).removeAll()

        #expect(FileManager.default.fileExists(atPath: kept.path))
    }

    @Test func theDirectoryIsIgnoredByGitAndPurgeKeepsTheIgnoreFile() throws {
        let root = Self.tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let delivery = MCPTokenFileDelivery(root: root)
        _ = try delivery.write(
            token: Self.fakeToken,
            expiresAt: Date(timeIntervalSince1970: 1_000),
            fingerprint: TokenFingerprint.of(Self.fakeToken)
        )
        let ignore = root.appendingPathComponent(".gitignore")
        #expect(try String(contentsOf: ignore, encoding: .utf8) == "*\n")

        delivery.purgeExpired(now: Date(timeIntervalSince1970: 2_000))
        #expect(try Self.tokenNames(in: root).isEmpty)
        delivery.removeAll()
        #expect(try String(contentsOf: ignore, encoding: .utf8) == "*\n")
    }

    @Test func anExistingIgnoreFileIsNotRewrittenAndAMissingOneIsRestored() throws {
        let root = Self.tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let delivery = MCPTokenFileDelivery(root: root)
        try delivery.prepare()
        let ignore = root.appendingPathComponent(".gitignore")
        try Data("mine\n".utf8).write(to: ignore)
        try delivery.prepare()
        #expect(try String(contentsOf: ignore, encoding: .utf8) == "mine\n")

        // A directory left by an earlier build, or a deleted file, gets one again.
        try FileManager.default.removeItem(at: ignore)
        try delivery.prepare()
        #expect(try String(contentsOf: ignore, encoding: .utf8) == "*\n")
    }

    @Test func prepareLeavesNoProbeFileBehind() throws {
        let root = Self.tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let delivery = MCPTokenFileDelivery(root: root)
        try delivery.prepare()
        try delivery.prepare()
        #expect(try FileManager.default.contentsOfDirectory(atPath: root.path) == [".gitignore"])
    }

    /// `KUBECONFIG` splits on `:`, the flag takes one path.
    @Test func kubectlUsagePassesAPathWithAColonAsOneFile() throws {
        let parent = Self.tempRoot()
        let chosen = parent.appendingPathComponent("a:b c", isDirectory: true)
        try FileManager.default.createDirectory(at: chosen, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: parent) }
        let delivery = MCPTokenFileDelivery(root: chosen.appendingPathComponent("gate425-tokens"))
        let rewritten = try delivery.deliverKubernetesKubeconfigReply(
            from: .object([
                "token": .string("eyJfake.k8s.sa.FIXEDTOKENCOLON509"),
                "server": .string("https://k8s.example:6443"),
                "ca_data": .string("Y2E="),
                "context": .string("prod"),
                "expires_at": .string(Self.expiresAt.formatted(.iso8601)),
            ]),
            now: Date(timeIntervalSince1970: 1_000)
        )
        guard case .object(let object) = rewritten,
              case .string(let file)? = object["kubeconfig_file"],
              case .object(let usage)? = object["usage"],
              case .string(let kubectl)? = usage["kubectl"]
        else {
            Issue.record("expected kubeconfig_file and usage")
            return
        }
        #expect(file.contains("a:b c"))
        #expect(kubectl == "kubectl --kubeconfig \(MCPTokenFileDelivery.shellQuoted(file)) …")
    }

    @Test func theParentFolderIsNeverCreated() throws {
        let parent = Self.tempRoot()
        let delivery = MCPTokenFileDelivery(root: parent.appendingPathComponent("gate425-tokens"))
        #expect(throws: AgentCallError.self) { try delivery.prepare() }
        #expect(!FileManager.default.fileExists(atPath: parent.path))
    }

    @Test func usagePathsAreOneShellWordEach() throws {
        let parent = Self.tempRoot()
        let chosen = parent.appendingPathComponent("Vadim's token folder $HOME", isDirectory: true)
        try FileManager.default.createDirectory(at: chosen, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: parent) }
        let delivery = MCPTokenFileDelivery(root: chosen.appendingPathComponent("gate425-tokens"))
        let rewritten = try delivery.deliverFileReply(
            from: Self.inlineResult(token: Self.fakeToken, expiresAt: Self.expiresAt),
            now: Date(timeIntervalSince1970: 1_000)
        )
        guard case .object(let object) = rewritten,
              case .object(let usage)? = object["usage"],
              case .string(let tokenFile)? = object["token_file"],
              case .string(let gitFile)? = object["git_config_file"],
              case .string(let curlFile)? = object["curl_header_file"],
              case .string(let git)? = usage["git"],
              case .string(let gh)? = usage["gh"],
              case .string(let curl)? = usage["curl"]
        else {
            Issue.record("expected paths and usage")
            return
        }
        let quoted = MCPTokenFileDelivery.shellQuoted
        #expect(git == "git -c include.path=\(quoted(gitFile)) <git args>")
        #expect(gh == "GH_TOKEN=\"$(cat \(quoted(tokenFile)))\" gh <args>")
        #expect(curl == "curl -H @\(quoted(curlFile)) <url>")
        #expect(try Self.shell("cat \(quoted(tokenFile))") == Self.fakeToken)
        #expect(try Self.shell("printf %s \"$(cat \(quoted(tokenFile)))\"") == Self.fakeToken)
        #expect(try Self.shell("printf %s @\(quoted(curlFile))") == "@" + curlFile)
    }

    private static func shell(_ command: String) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", command]
        let output = Pipe()
        process.standardOutput = output
        try process.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return String(decoding: data, as: UTF8.self)
    }

    @Test func unwritableDirectoryYieldsDeliveryFailedWithoutTokenInMessage() throws {
        let parent = Self.tempRoot()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: parent) }
        // Place a regular file where the token directory should be.
        let blocked = parent.appendingPathComponent("not-a-dir")
        try Data("x".utf8).write(to: blocked)
        let delivery = MCPTokenFileDelivery(root: blocked)
        let result = Self.inlineResult(token: Self.fakeToken, expiresAt: Self.expiresAt)
        do {
            _ = try delivery.deliverFileReply(from: result, now: Date(timeIntervalSince1970: 1_000))
            Issue.record("expected delivery_failed")
        } catch let error as AgentCallError {
            #expect(error.code == AgentErrorCode.deliveryFailed.rawValue)
            #expect(error.message.contains("minted"))
            #expect(!error.message.contains(Self.fakeToken))
            #expect(!MCPTokenFileDelivery.replyContainsTokenMaterial(error.message, token: Self.fakeToken))
        }
    }

    @Test func wrongDirectoryModeYieldsDeliveryFailed() throws {
        let root = Self.tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        try FileManager.default.setAttributes(
            [.posixPermissions: NSNumber(value: Int16(0o755))],
            ofItemAtPath: root.path
        )
        let delivery = MCPTokenFileDelivery(root: root)
        #expect(throws: AgentCallError.self) {
            try delivery.ensureDirectory()
        }
    }

    /// Symlink at the token root is refused (`lstat`); nothing is written through it.
    @Test func symlinkAtTokenRootIsRefusedAndWritesNothing() throws {
        let parent = Self.tempRoot()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: parent) }
        let target = parent.appendingPathComponent("target", isDirectory: true)
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
        try FileManager.default.setAttributes(
            [.posixPermissions: NSNumber(value: Int16(0o700))],
            ofItemAtPath: target.path
        )
        let link = parent.appendingPathComponent("link", isDirectory: true)
        try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: "target")
        let delivery = MCPTokenFileDelivery(root: link)
        #expect(throws: AgentCallError.self) {
            try delivery.ensureDirectory()
        }
        let result = Self.inlineResult(token: Self.fakeToken, expiresAt: Self.expiresAt)
        do {
            _ = try delivery.deliverFileReply(from: result, now: Date(timeIntervalSince1970: 1_000))
            Issue.record("expected delivery_failed for symlink root")
        } catch let error as AgentCallError {
            #expect(error.code == AgentErrorCode.deliveryFailed.rawValue)
            #expect(error.message.contains("minted"))
            #expect(error.message.contains("not a directory"))
            #expect(!error.message.contains(Self.fakeToken))
            #expect(!MCPTokenFileDelivery.replyContainsTokenMaterial(error.message, token: Self.fakeToken))
        }
        let names = try FileManager.default.contentsOfDirectory(atPath: target.path)
        #expect(names.isEmpty)
    }

    @Test func mcpFileDeliveryIsAskedOfTheAppAndItsPathsPassThrough() throws {
        let reply: AgentJSON = .object([
            "token_file": .string("/Users/someone/tokens/gate425-tokens/4102444800-abcdefabcdef.token"),
            "expires_at": .string("2100-01-01T00:00:00Z"),
        ])
        var seen: AgentRequest?
        let server = Gate425MCPServer(versionLine: "gate425 test") { request, _ in
            seen = request
            return reply
        }
        let line = server.handle(
            #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"github_token","arguments":{"owner":"o","permissions":{"contents":"read"},"min_remaining_minutes":45,"reason":"r","delivery":"file"}}}"#
        )
        #expect(seen?.delivery == "file")
        #expect(seen?.args?["delivery"] == nil)
        #expect(seen?.args?["min_remaining_minutes"] == .number(45))
        #expect(try Self.toolText(line) == Gate425MCPCodec.text(of: reply))
    }

    /// An app older than the tool ignores `delivery` and answers with the token.
    @Test func mcpFileDeliveryRefusesAReplyThatStillHoldsAToken() throws {
        for name in ["github_token", "infisical_token", "kubernetes_token"] {
            let server = Gate425MCPServer(versionLine: "t") { _, _ in
                Self.inlineResult(token: Self.fakeToken, expiresAt: Self.expiresAt)
            }
            let owner = name == "github_token" ? #""owner":"o","permissions":{"contents":"read"},"# : ""
            let response = try Self.json(server.handle(
                #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"\#(name)","arguments":{\#(owner)"reason":"r","delivery":"file"}}}"#
            ))
            let result = try #require(response["result"] as? [String: Any])
            #expect(result["isError"] as? Bool == true, "\(name)")
            let text = try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
            #expect(text.contains("delivery_failed"))
            #expect(!MCPTokenFileDelivery.replyContainsTokenMaterial(text, token: Self.fakeToken))
        }
    }

    @Test func aReplyWithPathsAndATokenIsStillRefused() {
        let both: AgentJSON = .object(["token": .string(Self.fakeToken), "token_file": .string("/x")])
        #expect(throws: AgentCallError.self) {
            try TokenFileReply.verified(both, op: AgentOp.githubToken)
        }
    }

    @Test func mcpInlineAndAbsentDeliveryMatchTodaysReply() throws {
        let payload: AgentJSON = .object([
            "token": .string(Self.fakeToken),
            "cached": .bool(true),
            "expires_at": .string("2100-01-01T00:00:00Z"),
            "repositories": .array([.string("gate425")]),
            "permissions": .object(["contents": .string("read")]),
            "grant_expires_at": .string("2100-01-01T04:00:00Z"),
        ])
        let expected = try Gate425MCPCodec.text(of: payload)

        let inlineServer = Gate425MCPServer(versionLine: "t") { _, _ in payload }
        let inlineText = try Self.toolText(inlineServer.handle(
            #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"github_token","arguments":{"owner":"o","permissions":{"contents":"read"},"reason":"r","delivery":"inline"}}}"#
        ))
        #expect(inlineText == expected)
        #expect(inlineText.contains("\"cached\":true"))

        let absentServer = Gate425MCPServer(versionLine: "t") { _, _ in payload }
        let absentText = try Self.toolText(absentServer.handle(
            #"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"github_token","arguments":{"owner":"o","permissions":{"contents":"read"},"reason":"r"}}}"#
        ))
        #expect(absentText == expected)
        #expect(absentText.contains(Self.fakeToken))
        #expect(absentText.contains("\"cached\":true"))
    }

    @Test func mcpToolsListKeepsTheFileDeliveryCommands() throws {
        let server = Gate425MCPServer(versionLine: "t") { _, _ in .null }
        let list = try Self.json(server.handle(#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#))
        let tools = try #require((list["result"] as? [String: Any])?["tools"] as? [[String: Any]])
        let token = try #require(tools.first { ($0["name"] as? String) == "github_token" })
        let props = try #require((token["inputSchema"] as? [String: Any])?["properties"] as? [String: Any])
        let delivery = try #require((props["delivery"] as? [String: Any])?["description"] as? String)
        let tokenDescription = try #require(token["description"] as? String)
        #expect(tokenDescription.contains("GH_TOKEN=\"$(cat <token_file>)\" gh"))
        #expect(delivery.hasPrefix("inline|file."))
        #expect(delivery.contains("git -c include.path=<git_config_file>"))
        #expect(delivery.contains("curl -H @<curl_header_file>"))
        let kubernetes = try #require(tools.first { ($0["name"] as? String) == "kubernetes_token" })
        let kubernetesDescription = try #require(kubernetes["description"] as? String)
        #expect(kubernetesDescription.contains("kubectl --kubeconfig <kubeconfig_file>"))
    }

    @Test func mcpUnknownDeliveryIsBadRequestToolError() throws {
        var calls = 0
        let server = Gate425MCPServer(versionLine: "t") { _, _ in
            calls += 1
            return .null
        }
        let response = try Self.json(server.handle(
            #"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"github_token","arguments":{"owner":"o","permissions":{"contents":"read"},"reason":"r","delivery":"pipe"}}}"#
        ))
        #expect(calls == 0)
        let result = try #require(response["result"] as? [String: Any])
        #expect(result["isError"] as? Bool == true)
        let text = try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
        #expect(text.contains("bad_request"))
        #expect(text.contains("delivery"))
    }

    // MARK: - Helpers

    private static func replaceRepeatedly(root: URL, token: String, fingerprint: String) async -> Int {
        let delivery = MCPTokenFileDelivery(root: root)
        var failures = 0
        for _ in 0..<250 {
            do {
                _ = try delivery.write(
                    token: token,
                    expiresAt: Self.expiresAt,
                    fingerprint: fingerprint,
                    includeHelpers: false
                )
            } catch {
                failures += 1
            }
        }
        return failures
    }

    private static func readRepeatedly(path: URL, oldBytes: Data, newBytes: Data) async -> (failures: Int, incomplete: Int) {
        var failures = 0
        var incomplete = 0
        for _ in 0..<2_000 {
            do {
                let bytes = try Data(contentsOf: path)
                if bytes != oldBytes && bytes != newBytes {
                    incomplete += 1
                }
            } catch {
                failures += 1
            }
        }
        return (failures, incomplete)
    }

    /// Path under tmp that does not exist yet; `ensureDirectory` creates it at 0700.
    private static func tempRoot() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("gate425-token-tests-\(UUID().uuidString)", isDirectory: true)
    }

    /// Directory entries other than the `.gitignore` every token directory carries.
    private static func tokenNames(in root: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: root.path).filter { $0 != ".gitignore" }
    }

    private static func posixMode(at url: URL) throws -> Int {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        let mode = try #require(attrs[.posixPermissions] as? NSNumber)
        return Int(mode.uint16Value) & 0o777
    }

    private static func inlineResult(token: String, expiresAt: Date) -> AgentJSON {
        .object([
            "token": .string(token),
            "expires_at": .string(expiresAt.formatted(.iso8601)),
            "repositories": .array([.string("gate425")]),
            "permissions": .object(["contents": .string("read")]),
            "grant_expires_at": .string("2100-01-01T04:00:00Z"),
        ])
    }

    private static func json(_ line: String?) throws -> [String: Any] {
        let text = try #require(line)
        let object = try JSONSerialization.jsonObject(with: Data(text.utf8))
        return try #require(object as? [String: Any])
    }

    private static func toolText(_ line: String?) throws -> String {
        let response = try json(line)
        let result = try #require(response["result"] as? [String: Any])
        return try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
    }
}
