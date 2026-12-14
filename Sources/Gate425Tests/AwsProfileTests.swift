import Foundation
import LocalAuthentication
import Testing

@testable import Gate425

// AWS/R2 profiles: uid, `--profile` / `--uid` selection, optional session token,
// `aws-env`, the MCP tool, the importer's uid rules and Check / Edit. Nothing here touches the
// keychain, the network or a path under the repo.

private let awsSecretValue = "aws-secret-value-do-not-leak"
private let awsTokenValue = "aws-session-token-do-not-leak"

private func awsWire(token: String? = nil) -> AgentJSON {
    var object: [String: AgentJSON] = [
        "Version": .number(1),
        "AccessKeyId": .string("AKIAEXAMPLE"),
        "SecretAccessKey": .string(awsSecretValue),
        "Expiration": .string("2026-12-09T12:00:00Z"),
        "Profile": .string("r2-example"),
        "Uid": .string("aws_7f3a9c"),
    ]
    if let token { object["SessionToken"] = .string(token) }
    return .object(object)
}

// MARK: - uid, record, store

struct AwsUIDTests {
    @Test func uidFormatAndLegacyRecordDecode() throws {
        let id = try #require(UUID(uuidString: "7F3A9C12-0000-4000-8000-000000000000"))
        #expect(R2ProfileRecord.uid(for: id) == "aws_7f3a9c")
        #expect(R2ProfileRecord.uid(for: UUID()).wholeMatch(of: /aws_[0-9a-f]{6}/) != nil)
        // The KV helper moved to the shared one without changing its output.
        #expect(KVSourceRecord.uid(for: id) == "kv_7f3a9c")

        // A record stored before has no accessKeyId and still decodes; uid is derived.
        let legacy = """
        {"id":"\(id.uuidString)","alias":"r2-example","keychainAccount":"r2-profile.\(id.uuidString.lowercased())","importedAt":770000000}
        """
        let record = try JSONDecoder().decode(R2ProfileRecord.self, from: Data(legacy.utf8))
        #expect(record.accessKeyId == nil)
        #expect(record.uid == "aws_7f3a9c")
    }

    private func record(_ uuid: String, _ alias: String) -> R2ProfileRecord {
        let id = UUID(uuidString: uuid)!
        return R2ProfileRecord(
            id: id,
            alias: alias,
            keychainAccount: R2ProfileRecord.keychainAccount(for: id),
            importedAt: Date(timeIntervalSince1970: 1_790_000_000)
        )
    }

    @Test func lookupByUidIsExactAndAmbiguousOnDuplicate() {
        let one = record("7F3A9C00-0000-4000-8000-000000000001", "one")
        let two = record("AB12CD00-0000-4000-8000-000000000002", "two")
        #expect(R2ProfileStore.lookup(uid: "aws_ab12cd", in: [one, two]) == .found(two))
        #expect(R2ProfileStore.lookup(uid: "AWS_AB12CD", in: [one, two]) == .unknown)
        #expect(R2ProfileStore.lookup(uid: "aws_000000", in: [one, two]) == .unknown)
        #expect(R2ProfileStore.lookup(uid: "", in: [one, two]) == .unknown)

        let twin = record("7F3A9C99-1111-4000-8000-000000000003", "twin")
        #expect(twin.uid == one.uid)
        #expect(R2ProfileStore.lookup(uid: "aws_7f3a9c", in: [one, twin]) == .ambiguous)
    }

    @Test func resolveByArgumentsUsesUidOrProfileOrTheSingleProfile() {
        let one = record("7F3A9C00-0000-4000-8000-000000000001", "one")
        let two = record("AB12CD00-0000-4000-8000-000000000002", "two")
        let list = [one, two]
        #expect(R2ProfileStore.resolve(ValidatedAwsCredentialArguments(uid: "aws_ab12cd"), in: list) == .found(two))
        #expect(R2ProfileStore.resolve(ValidatedAwsCredentialArguments(profile: "ONE"), in: list) == .found(one))
        #expect(R2ProfileStore.resolve(ValidatedAwsCredentialArguments(), in: list) == .ambiguous)
        #expect(R2ProfileStore.resolve(ValidatedAwsCredentialArguments(), in: [one]) == .found(one))
        #expect(R2ProfileStore.resolve(ValidatedAwsCredentialArguments(), in: []) == .notConfigured)
    }

    @Test func aProfileNameMayNotEqualAnotherProfilesUidOrId() {
        let one = record("7F3A9C00-0000-4000-8000-000000000001", "one")
        #expect(R2ProfileStore.isNameTaken("AWS_7F3A9C", in: [one]))
        #expect(R2ProfileStore.isNameTaken("one", in: [one]))
        #expect(!R2ProfileStore.isNameTaken("one", excluding: one.id, in: [one]))
        #expect(!R2ProfileStore.isNameTaken("other", in: [one]))
    }
}

// MARK: - Credential blob and credential_process

struct AwsCredentialBlobTests {
    @Test func aBlobWrittenBeforeTheSessionTokenStillDecodes() throws {
        var data = Data(#"{"accessKeyId":"AKIAOLD","alias":"r2-example","secretAccessKey":"old-secret"}"#.utf8)
        let blob = SecretBytes.consuming(&data)
        let credential = try R2Credential.deserialize(blob)
        defer { credential.wipeSecret() }
        #expect(credential.accessKeyId == "AKIAOLD")
        #expect(credential.sessionToken == nil)
    }

    @Test func sessionTokenRoundTripsAndABlankOneMeansNone() throws {
        let credential = try R2Credential(
            accessKeyId: "AKIAEXAMPLE",
            secretAccessKey: R2Fixture.secret("s"),
            alias: "r2-example",
            sessionToken: "  tok  "
        )
        #expect(credential.sessionToken == "tok")
        let blob = try credential.serialize()
        defer { blob.wipe() }
        let restored = try R2Credential.deserialize(blob)
        defer { restored.wipeSecret() }
        #expect(restored.sessionToken == "tok")
        #expect(!String(describing: restored).contains("tok"))

        let blank = try R2Credential(
            accessKeyId: "AKIAEXAMPLE",
            secretAccessKey: R2Fixture.secret("s"),
            alias: "r2-example",
            sessionToken: "   "
        )
        #expect(blank.sessionToken == nil)
        let plain = try blank.serialize()
        defer { plain.wipe() }
        #expect(!String(decoding: plain.withUnsafeBytes { Data($0) }, as: UTF8.self).contains("sessionToken"))
        #expect(try credential.withAlias("renamed").sessionToken == "tok")
    }

    @Test func credentialProcessJSONHasSessionTokenOnlyWhenSet() async throws {
        let ends = Date(timeIntervalSince1970: 1_700_000_900)
        for token in [nil, awsTokenValue] as [String?] {
            let credential = try R2Credential(
                accessKeyId: "AKIAEXAMPLE",
                secretAccessKey: R2Fixture.secret("s"),
                alias: "r2-example",
                sessionToken: token
            )
            let minter = R2CredentialMinter(credential: credential, clock: FixedClock(), grantEndsAt: ends)
            let handed = try await minter.temporaryCredential(grantEndsAt: ends)
            guard case .object(let object) = handed.credentialProcessJSON else {
                Issue.record("expected object")
                return
            }
            if let token {
                #expect(Set(object.keys) == ["Version", "AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration"])
                #expect(object["SessionToken"] == .string(token))
                #expect(!String(describing: handed).contains(token))
            } else {
                #expect(Set(object.keys) == ["Version", "AccessKeyId", "SecretAccessKey", "Expiration"])
            }
        }
    }

    private struct FixedClock: GitHubClock {
        func now() -> Date { Date(timeIntervalSince1970: 1_700_000_000) }
    }
}

// MARK: - Arguments, CLI parser, aws-env

struct AwsArgumentsTests {
    private func cli(_ arguments: [String]) -> Result<ValidatedAwsCredentialArguments, AwsCredentialCLIParser.ParseError> {
        AwsCredentialCLIParser.parse(arguments)
    }

    private func message(_ arguments: [String]) -> String? {
        if case .failure(let error) = cli(arguments) { return error.message }
        return nil
    }

    @Test func cliTakesExactlyOneOfProfileOrUid() {
        #expect(cli(["--profile", "r2-example"]) == .success(ValidatedAwsCredentialArguments(profile: "r2-example")))
        #expect(cli(["--uid", "aws_7f3a9c"]) == .success(ValidatedAwsCredentialArguments(uid: "aws_7f3a9c")))
        #expect(cli(["--uid", "  aws_7f3a9c "]) == .success(ValidatedAwsCredentialArguments(uid: "aws_7f3a9c")))
        #expect(message(["--profile", "a", "--uid", "aws_000001"]) == "Pass exactly one of --profile or --uid.")
        #expect(message([]) == "Pass exactly one of --profile or --uid.")
        #expect(message(["--profile"]) == "--profile needs a value.")
        #expect(message(["--uid", "  "]) == "--uid needs a value.")
        #expect(message(["--profile", "a", "--profile", "b"]) == "--profile given twice.")
        #expect(message(["--uid", "x", "--uid", "y"]) == "--uid given twice.")
        #expect(message(["--source", "a"]) == "Unknown argument --source.")
        #expect(message(["r2-example"]) == "Unknown argument r2-example.")
        #expect(GateExit.usage == 64)
        #expect(VersionLine.usage.contains("gate425 aws-credential (--profile <name> | --uid <uid>)"))
        #expect(VersionLine.usage.contains("gate425 aws-env (--profile <name> | --uid <uid>)"))
    }

    @Test func wireArgsParseAndRefuseBothSelectors() throws {
        let both: [String: AgentJSON] = ["profile": .string("a"), "uid": .string("aws_000001")]
        #expect(throws: AgentCallError.self) { _ = try ValidatedAwsCredentialArguments.parse(both) }
        #expect(throws: AgentCallError.self) {
            _ = try ValidatedAwsCredentialArguments.parse(["uid": .number(1)])
        }
        #expect(throws: AgentCallError.self) {
            _ = try ValidatedAwsCredentialArguments.parse(["delivery": .string("file")])
        }
        // Neither stays valid on the wire: the broker picks the single imported profile.
        #expect(try ValidatedAwsCredentialArguments.parse([:]) == ValidatedAwsCredentialArguments())
        #expect(try ValidatedAwsCredentialArguments.parse(nil) == ValidatedAwsCredentialArguments())
        #expect(try ValidatedAwsCredentialArguments.parse(["profile": .string("  ")]) == ValidatedAwsCredentialArguments())
        let byUid = try ValidatedAwsCredentialArguments.parse(["uid": .string(" aws_7f3a9c ")])
        #expect(byUid == ValidatedAwsCredentialArguments(uid: "aws_7f3a9c"))
        #expect(try ValidatedAwsCredentialArguments.parse(byUid.wireArgs) == byUid)
        let byName = try ValidatedAwsCredentialArguments.parse(["profile": .string("r2-example")])
        #expect(byName.wireArgs == ["profile": .string("r2-example")])
    }

    @Test func exportLinesQuoteAndOmitAnAbsentSessionToken() throws {
        let plain = try #require(AwsCredentialWire.exportLines(from: awsWire()))
        #expect(plain == "export AWS_ACCESS_KEY_ID='AKIAEXAMPLE'\nexport AWS_SECRET_ACCESS_KEY='\(awsSecretValue)'\nunset AWS_SESSION_TOKEN")

        let withToken = try #require(AwsCredentialWire.exportLines(from: awsWire(token: "tok'en $(x)")))
        #expect(withToken.hasSuffix("\nexport AWS_SESSION_TOKEN='tok'\\''en $(x)'"))
        #expect(withToken.split(separator: "\n").count == 3)

        #expect(AwsCredentialWire.exportLines(from: .string("x")) == nil)
        #expect(AwsCredentialWire.exportLines(from: .object(["AccessKeyId": .string("a")])) == nil)
        #expect(AwsCredentialWire.exportLines(
            from: .object(["AccessKeyId": .string("a"), "SecretAccessKey": .string("b"), "SessionToken": .number(1)])
        ) == nil)
    }

    @Test func evalRoundTripsTrickyValuesThroughPOSIXSh() throws {
        for token in ["it's", "$HOME `echo pwned` \"dq\" \\", "line1\nline2", "-n"] {
            let output = try #require(AwsCredentialWire.exportLines(from: awsWire(token: token)))
            #expect(try Self.shell(output, printing: "AWS_SESSION_TOKEN") == token, "\(token.debugDescription)")
            #expect(try Self.shell(output, printing: "AWS_ACCESS_KEY_ID") == "AKIAEXAMPLE")
            #expect(try Self.shell(output, printing: "AWS_SECRET_ACCESS_KEY") == awsSecretValue)
        }
    }

    @Test func evalWithoutSessionTokenClearsTokenFromPreviousProfile() throws {
        let tokenProfile = try #require(AwsCredentialWire.exportLines(from: .object([
            "AccessKeyId": .string("first-key"),
            "SecretAccessKey": .string("first-secret"),
            "SessionToken": .string("first-token"),
        ])))
        let plainProfile = try #require(AwsCredentialWire.exportLines(from: .object([
            "AccessKeyId": .string("second-key"),
            "SecretAccessKey": .string("second-secret"),
        ])))
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", #"eval "$FIRST"; [ "$AWS_ACCESS_KEY_ID" = first-key ] && [ "$AWS_SECRET_ACCESS_KEY" = first-secret ] && [ "$AWS_SESSION_TOKEN" = first-token ] || exit 10; eval "$SECOND"; [ "$AWS_ACCESS_KEY_ID" = second-key ] && [ "$AWS_SECRET_ACCESS_KEY" = second-secret ] && [ "${AWS_SESSION_TOKEN+x}" != x ] || exit 11; printf ok"#]
        process.environment = ["FIRST": tokenProfile, "SECOND": plainProfile, "PATH": "/usr/bin:/bin"]
        let pipe = Pipe()
        process.standardOutput = pipe
        try process.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        #expect(process.terminationStatus == 0)
        #expect(String(decoding: data, as: UTF8.self) == "ok")
    }

    private static func shell(_ output: String, printing key: String) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", "eval \"$OUT\"; printf %s \"$\(key)\""]
        process.environment = ["OUT": output, "PATH": "/usr/bin:/bin"]
        let pipe = Pipe()
        process.standardOutput = pipe
        try process.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return String(decoding: data, as: UTF8.self)
    }

    @Test func credentialProcessViewDropsProfileAndUidAndKeepsTheToken() throws {
        let printed = try #require(AwsCredentialWire.credentialProcessObject(from: awsWire(token: awsTokenValue)))
        guard case .object(let object) = printed else {
            Issue.record("not an object")
            return
        }
        #expect(Set(object.keys) == ["Version", "AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration"])
        #expect(AwsCredentialWire.credentialProcessObject(from: .null) == nil)
    }
}

// MARK: - MCP tool

private func decode(_ line: String?) throws -> [String: Any] {
    let text = try #require(line)
    return try #require(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
}

private final class AwsRequestLog: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [AgentRequest] = []
    var requests: [AgentRequest] { lock.withLock { items } }
    func append(_ request: AgentRequest) { lock.withLock { items.append(request) } }
}

@Suite struct AwsMCPToolTests {
    @Test func theToolDefinitionHasTheSchemaAndNoDelivery() throws {
        let definitions = Gate425MCPTools.definitions()
        let tool = try #require(definitions.first { ($0["name"] as? String) == "aws_credential" })
        let schema = try #require(tool["inputSchema"] as? [String: Any])
        let properties = try #require(schema["properties"] as? [String: Any])
        #expect(Set(properties.keys) == ["profile", "uid", "reason"])
        #expect(properties["delivery"] == nil)
        #expect(Set(try #require(schema["required"] as? [String])) == ["reason"])
        let description = try #require(tool["description"] as? String)
        #expect(description.contains("INLINE"))
        #expect(description.contains("never written to a file"))
        #expect(description.contains("Touch ID"))

        let catalog = try #require(definitions.first { ($0["name"] as? String) == "catalog" })
        let catalogText = try #require(catalog["description"] as? String)
        #expect(catalogText.contains("AWS/R2 profiles"))
        #expect(catalogText.contains("never the secret or session token"))
    }

    @Test func theInstructionsNameTheTool() throws {
        let server = Gate425MCPServer(versionLine: "gate425 test") { _, _ in .null }
        let initialize = try decode(server.handle(
            #"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}"#
        ))
        let instructions = try #require((initialize["result"] as? [String: Any])?["instructions"] as? String)
        #expect(instructions.contains("aws_credential"))
    }

    @Test func aCallMapsToTheWireAndReturnsTheReplyInlineWithNoFile() throws {
        let root = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-aws-mcp-tests-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let log = AwsRequestLog()
        let server = Gate425MCPServer(
            versionLine: "gate425 test",
            tokenFiles: MCPTokenFileDelivery(root: root)
        ) { request, timeout in
            log.append(request)
            #expect(timeout == AgentClientTimeout.operation)
            return awsWire(token: awsTokenValue)
        }
        let response = try decode(server.handle(
            #"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"aws_credential","arguments":{"uid":"aws_7f3a9c","reason":"terragrunt plan"}}}"#
        ))
        let result = try #require(response["result"] as? [String: Any])
        #expect(result["isError"] as? Bool == false)
        let request = try #require(log.requests.first)
        #expect(request.op == AgentOp.awsCredential)
        #expect(request.reason == "terragrunt plan")
        #expect(request.args == ["uid": .string("aws_7f3a9c")])

        let text = try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
        let body = try #require(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        #expect(body["access_key_id"] as? String == "AKIAEXAMPLE")
        #expect(body["secret_access_key"] as? String == awsSecretValue)
        #expect(body["session_token"] as? String == awsTokenValue)
        #expect(body["expiration"] as? String == "2026-12-09T12:00:00Z")
        #expect(body["profile"] as? String == "r2-example")
        #expect(body["uid"] as? String == "aws_7f3a9c")
        #expect(body["token_file"] == nil)
        // No delivery path ran: the token cache root was never created.
        #expect(!FileManager.default.fileExists(atPath: root.path))
    }

    @Test func aReplyWithoutATokenHasNoSessionTokenKey() throws {
        let server = Gate425MCPServer(versionLine: "gate425 test") { _, _ in awsWire() }
        let response = try decode(server.handle(
            #"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"aws_credential","arguments":{"profile":"r2-example","reason":"r"}}}"#
        ))
        let result = try #require(response["result"] as? [String: Any])
        let text = try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
        let body = try #require(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        #expect(body["session_token"] == nil)
    }

    @Test func badArgumentsAreRefusedBeforeTheChannel() throws {
        let log = AwsRequestLog()
        let server = Gate425MCPServer(versionLine: "gate425 test") { request, _ in
            log.append(request)
            return .null
        }
        let calls = [
            #"{"profile":"a","uid":"aws_000001","reason":"r"}"#,
            #"{"reason":"r"}"#,
            #"{"profile":"a","delivery":"file","reason":"r"}"#,
            #"{"profile":"a"}"#,
        ]
        for (index, arguments) in calls.enumerated() {
            let response = try decode(server.handle(
                #"{"jsonrpc":"2.0","id":\#(10 + index),"method":"tools/call","params":{"name":"aws_credential","arguments":\#(arguments)}}"#
            ))
            #expect(response["error"] != nil, "\(arguments)")
        }
        #expect(log.requests.isEmpty)
    }
}

// MARK: - Importer: uid, session token, Check, Edit

@MainActor
struct AwsImporterTests {
    @MainActor
    private final class Harness {
        let suite = "gate425-aws-importer-\(UUID().uuidString)"
        let keyStore = InfisicalMemoryKeyStore()
        var approve = true
        var confirmations = 0
        var endedGrants = 0
        var queue: [UUID] = []
        var clock = Date(timeIntervalSince1970: 1_700_000_000)

        var defaults: UserDefaults { UserDefaults(suiteName: suite)! }
        var store: R2ProfileStore { R2ProfileStore(defaults: defaults) }

        init() { UserDefaults(suiteName: suite)!.removePersistentDomain(forName: suite) }
        deinit { UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite) }

        func importer() -> R2ProfileImporter {
            var importer = R2ProfileImporter(
                secretSource: KeychainR2SecretSource(store: keyStore),
                profileStore: store,
                biometryAvailable: { true },
                confirmWithBiometry: { [self] in
                    confirmations += 1
                    return approve ? VaultAuthorization(context: LAContext()) : nil
                },
                endProfileGrants: { [self] in endedGrants += 1 },
                now: { [self] in clock }
            )
            importer.makeID = { [self] in queue.isEmpty ? UUID() : queue.removeFirst() }
            return importer
        }

        @discardableResult
        func seed(alias: String = "r2-example", token: String? = nil) async throws -> R2ProfileRecord {
            let record = try await importer().importProfile(
                alias: alias,
                accessKeyId: "AKIAEXAMPLE",
                secretAccessKey: R2Fixture.secret("secret-1"),
                sessionToken: token
            )
            confirmations = 0
            endedGrants = 0
            return record
        }

        func sealed(_ record: R2ProfileRecord) throws -> R2Credential {
            try KeychainR2SecretSource(store: keyStore)
                .load(for: record, authorization: VaultAuthorization(context: LAContext()))
        }
    }

    @Test func importStoresTheAccessKeyIdAndTheTokenAndADerivedUid() async throws {
        let h = Harness()
        let record = try await h.seed(token: awsTokenValue)
        #expect(record.accessKeyId == "AKIAEXAMPLE")
        #expect(record.uid == R2ProfileRecord.uid(for: record.id))
        #expect(h.store.profiles() == [record])
        let sealed = try h.sealed(record)
        defer { sealed.wipeSecret() }
        #expect(sealed.sessionToken == awsTokenValue)
        // The display record never carries the secret or the token.
        let stored = try #require(h.defaults.data(forKey: R2ProfileStore.profilesKey))
        let text = String(decoding: stored, as: UTF8.self)
        #expect(!text.contains("secret-1") && !text.contains(awsTokenValue))
    }

    @Test func importDrawsAnotherIdWhenTheUidIsTaken() async throws {
        let h = Harness()
        let first = try #require(UUID(uuidString: "7F3A9C12-0000-4000-8000-000000000001"))
        let clashing = try #require(UUID(uuidString: "7F3A9C99-1111-4000-8000-000000000002"))
        let free = try #require(UUID(uuidString: "AB12CD00-0000-4000-8000-000000000003"))
        h.queue = [first]
        let one = try await h.seed(alias: "one")
        #expect(one.id == first)

        h.queue = [clashing, free]
        let two = try await h.seed(alias: "two")
        #expect(two.id == free)
        #expect(Set(h.store.profiles().map(\.uid)).count == 2)
    }

    @Test func importRefusesANameThatIsAnotherProfilesUid() async throws {
        let h = Harness()
        let id = try #require(UUID(uuidString: "7F3A9C12-0000-4000-8000-000000000001"))
        h.queue = [id]
        try await h.seed(alias: "one")
        await #expect(throws: VaultError.invalidConfig) {
            _ = try await h.importer().importProfile(
                alias: "aws_7f3a9c",
                accessKeyId: "AKIAOTHER",
                secretAccessKey: R2Fixture.secret("x")
            )
        }
        #expect(h.store.profiles().count == 1)
    }

    @Test func checkReturnsTheAccessKeyIdAndFillsAnOldRecord() async throws {
        let h = Harness()
        let record = try await h.seed(token: awsTokenValue)
        // A older record: no access key id in the list.
        var old = record
        old.accessKeyId = nil
        h.store.upsert(old)

        let keyId = try await h.importer().check(id: record.id)
        #expect(keyId == "AKIAEXAMPLE")
        #expect(h.confirmations == 1)
        #expect(h.store.profiles().first?.accessKeyId == "AKIAEXAMPLE")

        h.approve = false
        await #expect(throws: VaultError.cancelled) { _ = try await h.importer().check(id: record.id) }
        await #expect(throws: VaultError.notConfigured) { _ = try await h.importer().check(id: UUID()) }
    }

    @Test func editReplacesSecretKeyIdAndTokenUnderTheSessionsTouchIdAndEndsGrants() async throws {
        let h = Harness()
        let record = try await h.seed(token: awsTokenValue)
        let session = try await h.importer().beginEdit(id: record.id)
        defer { session.end() }
        #expect(h.confirmations == 1)
        #expect(session.credential.sessionToken == awsTokenValue)

        let saved = try await h.importer().saveEdit(
            id: record.id,
            alias: "r2-renamed",
            accessKeyId: "AKIANEW",
            secretAccessKey: R2Fixture.secret("secret-2"),
            sessionToken: .clear,
            session: session
        )
        #expect(h.confirmations == 1, "the session's Touch ID covers the write")
        #expect(saved.id == record.id && saved.uid == record.uid)
        #expect(saved.alias == "r2-renamed" && saved.accessKeyId == "AKIANEW")
        #expect(h.endedGrants == 1)
        let sealed = try h.sealed(saved)
        defer { sealed.wipeSecret() }
        #expect(sealed.accessKeyId == "AKIANEW")
        #expect(sealed.alias == "r2-renamed")
        #expect(sealed.sessionToken == nil)
        #expect(sealed.secretAccessKey.hasSameBytes(as: R2Fixture.secret("secret-2")))
    }

    @Test func editKeepsTheSecretAndAToken_andARenameAloneKeepsGrants() async throws {
        let h = Harness()
        let record = try await h.seed(token: awsTokenValue)
        let session = try await h.importer().beginEdit(id: record.id)
        defer { session.end() }

        // Rename only, under the session: no new Touch ID, grants stay, secret and token kept.
        let renamed = try await h.importer().saveEdit(
            id: record.id,
            alias: "r2-renamed",
            accessKeyId: nil,
            secretAccessKey: nil,
            session: session
        )
        #expect(h.confirmations == 1)
        #expect(h.endedGrants == 0)
        #expect(renamed.alias == "r2-renamed")
        let sealed = try h.sealed(renamed)
        defer { sealed.wipeSecret() }
        #expect(sealed.alias == "r2-renamed")
        #expect(sealed.sessionToken == awsTokenValue)
        #expect(sealed.accessKeyId == "AKIAEXAMPLE")

        // A new token with the old secret kept.
        let withToken = try await h.importer().saveEdit(
            id: record.id,
            alias: "r2-renamed",
            accessKeyId: nil,
            secretAccessKey: nil,
            sessionToken: .set("tok-2"),
            session: session
        )
        #expect(h.endedGrants == 1)
        let again = try h.sealed(withToken)
        defer { again.wipeSecret() }
        #expect(again.sessionToken == "tok-2")
        #expect(again.secretAccessKey.hasSameBytes(as: R2Fixture.secret("secret-1")))
    }

    @Test func editWithoutASessionAsksTouchIdAndRefusesATakenName() async throws {
        let h = Harness()
        let one = try await h.seed(alias: "one")
        let two = try await h.seed(alias: "two")
        await #expect(throws: VaultError.invalidConfig) {
            _ = try await h.importer().saveEdit(
                id: two.id, alias: "ONE", accessKeyId: nil, secretAccessKey: nil, session: nil
            )
        }
        await #expect(throws: VaultError.invalidConfig) {
            _ = try await h.importer().saveEdit(
                id: two.id, alias: one.uid, accessKeyId: nil, secretAccessKey: nil, session: nil
            )
        }
        #expect(h.confirmations == 0)

        let saved = try await h.importer().saveEdit(
            id: two.id, alias: "two", accessKeyId: "AKIAFRESH", secretAccessKey: nil, session: nil
        )
        #expect(h.confirmations == 1)
        #expect(saved.accessKeyId == "AKIAFRESH")
        let sealed = try h.sealed(saved)
        defer { sealed.wipeSecret() }
        #expect(sealed.secretAccessKey.hasSameBytes(as: R2Fixture.secret("secret-1")))

        h.approve = false
        await #expect(throws: VaultError.cancelled) {
            _ = try await h.importer().saveEdit(
                id: two.id, alias: "two", accessKeyId: "AKIAOTHER", secretAccessKey: nil, session: nil
            )
        }
        #expect(h.store.profiles().first { $0.id == two.id }?.accessKeyId == "AKIAFRESH")
    }
}

// MARK: - Relay

private actor AwsRecordingGateway: RelayGateway {
    private(set) var forwards: [(op: String, args: Data?)] = []

    func pingInfo() async -> RelayPingInfo { RelayPingInfo(gateName: "macbook", reachable: true) }

    func forward(
        op: String,
        args: Data?,
        identity: RelayWireIdentity,
        reason: String?
    ) async -> Result<AgentJSON, RelayForwardFailure> {
        forwards.append((op, args))
        return .success(awsWire(token: awsTokenValue))
    }
}

@Suite struct AwsRelayHandlerTests {
    @Test func aPairedMacForwardsAwsCredentialWithItsArgsAndGetsTheWireReply() async throws {
        let gateway = AwsRecordingGateway()
        let handler = RelayRequestHandler(gateway: gateway)
        let args = ValidatedAwsCredentialArguments(uid: "aws_7f3a9c").wireArgs
        let response = await handler.handle(
            AgentRequest(op: AgentOp.awsCredential, args: args, reason: "terragrunt plan"),
            from: BrokerTests.claudePeer
        )
        #expect(response.ok)
        #expect(response.result == awsWire(token: awsTokenValue))
        let forwards = await gateway.forwards
        #expect(forwards.count == 1)
        #expect(forwards.first?.op == AgentOp.awsCredential)
        let sent = try #require(forwards.first?.args)
        #expect(try JSONDecoder().decode(AgentJSON.self, from: sent) == .object(args))
    }
}

@MainActor
@Suite struct AwsRelayGateTests {
    private typealias Fixture = GateRelayCoordinatorTests

    private func attach(transport: Fixture.FakeTransport, relay: PairedRelay) throws -> ApprovalConnectionID {
        let id = transport.connect(identity: relay.relayID.uuidString)
        let hello = try #require(transport.lastSent(to: id))
        let challenge = try #require(hello.attachChallenge)
        var attach = ApprovalSessionProof.attachEnvelope(
            approverID: relay.relayID,
            trustKey: relay.trustKey,
            challenge: challenge,
            macID: "mac-id",
            deviceName: nil
        )
        attach.role = ApprovalRelayWire.role
        transport.onEnvelope?(id, attach)
        return id
    }

    private func relayCall(args: AgentJSON, reason: String?) throws -> ApprovalEnvelope {
        let identity = RelayWireIdentity(
            key: "agentCLI:/opt/claude",
            kind: "agentCLI",
            displayName: "Claude Code",
            detail: nil,
            pid: 99
        )
        return try #require(ApprovalRelayWire.relayCall(
            callID: "call-aws",
            op: "aws_credential",
            args: try JSONEncoder().encode(args),
            identity: identity,
            reason: reason
        ))
    }

    private func pairedRelay() -> PairedRelay {
        PairedRelay(
            relayID: UUID(),
            name: "mini.local",
            trustKey: Data(repeating: 0x42, count: 32),
            pairedAt: Date(timeIntervalSince1970: 1_800_000_000)
        )
    }

    @Test func relayedAwsCredentialReachesTheBrokerWithHostAndRelayName() async throws {
        let relay = pairedRelay()
        let transport = Fixture.FakeTransport()
        let broker = Fixture.FakeBroker()
        broker.awsResult = .success(awsWire(token: awsTokenValue))
        let coordinator = GateRelayCoordinator(
            transport: transport,
            store: InMemoryPairedRelayStore(relays: [relay]),
            broker: broker,
            macID: "mac-id",
            macName: "gate425 on Test",
            linkClock: Fixture.ManualClock()
        )
        coordinator.start()
        let id = try attach(transport: transport, relay: relay)

        let args = ValidatedAwsCredentialArguments(uid: "aws_7f3a9c").wireArgs
        transport.onEnvelope?(id, try relayCall(args: .object(args), reason: "terragrunt plan"))
        try await Task.sleep(for: .milliseconds(50))

        let call = try #require(broker.awsCalls.first)
        #expect(broker.awsCalls.count == 1)
        #expect(call.arguments == ValidatedAwsCredentialArguments(uid: "aws_7f3a9c"))
        #expect(call.host == relay.relayID.uuidString)
        #expect(call.relayName == "mini.local")
        #expect(call.reason == "terragrunt plan")
        let reply = try #require(transport.sent.last { $0.connection == id && $0.envelope.type == .relayReply }?.envelope)
        let result = try #require(reply.relayResult)
        #expect(try JSONDecoder().decode(AgentJSON.self, from: result) == awsWire(token: awsTokenValue))
        withExtendedLifetime(coordinator) {}
    }

    @Test func bothSelectorsAreRefusedBeforeTheBroker() async throws {
        let relay = pairedRelay()
        let transport = Fixture.FakeTransport()
        let broker = Fixture.FakeBroker()
        let coordinator = GateRelayCoordinator(
            transport: transport,
            store: InMemoryPairedRelayStore(relays: [relay]),
            broker: broker,
            macID: "mac-id",
            macName: "gate425 on Test",
            linkClock: Fixture.ManualClock()
        )
        coordinator.start()
        let id = try attach(transport: transport, relay: relay)
        transport.onEnvelope?(
            id,
            try relayCall(args: .object(["profile": .string("a"), "uid": .string("aws_000001")]), reason: "r")
        )
        try await Task.sleep(for: .milliseconds(50))
        #expect(broker.awsCalls.isEmpty)
        let reply = try #require(transport.sent.last { $0.connection == id && $0.envelope.type == .relayReply }?.envelope)
        #expect(String(decoding: try #require(reply.relayError), as: UTF8.self).contains("bad_request"))
        withExtendedLifetime(coordinator) {}
    }

    @Test func theForwardedCallIsLoggedWithProfileOrUidAsTheSummary() {
        #expect(UIFormatting.relayRequestSummary(
            op: AgentOp.awsCredential,
            args: try? JSONEncoder().encode(AgentJSON.object(["uid": .string("aws_7f3a9c")]))
        ) == "aws_7f3a9c")
        #expect(UIFormatting.relayRecentDetailLine(op: AgentOp.awsCredential, summary: "r2-example") == "aws · r2-example")
    }
}
