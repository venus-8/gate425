import Foundation
import Testing
@testable import Gate425

/// Broker path for `aws_credential`. Lives in its own suite so `-only-testing:Gate425Tests/R2BrokerTests` selects it.
struct R2BrokerTests {
    @Test func r2LoginIsPerProfileAndSecondCallReusesSameCredential() async throws {
        let pets = Self.profileRecord(Self.profileA, alias: "tg_pets_v2")
        let other = Self.profileRecord(Self.profileB, alias: "other")
        let box = MutableBox([pets, other])
        let h = BrokerHarness(profiles: { @Sendable in box.value })

        let first = try await h.awsCredential(profile: "TG_PETS_V2").get()
        #expect(h.authorizer.callCount == 1)
        #expect(h.authorizer.requests[0].requiresLocalBiometry == true)
        #expect(h.authorizer.requests[0].loginTitleOwner == "AWS · tg_pets_v2")
        #expect(h.authorizer.requests[0].ttlMinutes == 15)
        #expect(h.authorizer.requests[0].r2Alias == "tg_pets_v2")
        #expect(first.alias == "tg_pets_v2")
        #expect(first.profileID == pets.id)
        #expect(h.r2Secrets.loads == 1)
        let expectedKey = GrantKey.make(
            for: BrokerTests.claude,
            subject: .r2(profileID: pets.id),
            tier: .login
        )
        #expect(expectedKey.rendered == "r2:\(pets.id.uuidString.lowercased())|tier:login")
        let recent = await h.broker.snapshot().recentRequests
        #expect(recent.first?.op == AgentOp.awsCredential)
        #expect(recent.first?.target == "tg_pets_v2")
        #expect(recent.first?.outcome == .served)

        let second = try await h.awsCredential(profile: pets.id.uuidString).get()
        #expect(h.authorizer.callCount == 1, "the same profile reuses the grant")
        #expect(second.credential == first.credential)
        #expect(h.r2Secrets.loads == 1)
        #expect(h.audit.records.filter { $0.provider == .r2 }.map(\.grantID) == [
            Self.firstR2GrantID(h), Self.firstR2GrantID(h),
        ])
        #expect(h.audit.records.last?.cached == true)

        let otherReply = try await h.awsCredential(profile: "other").get()
        #expect(h.authorizer.callCount == 2)
        #expect(otherReply.profileID == other.id)
        #expect(await h.broker.snapshot().grants.count == 2)
    }

    @Test func r2MinutesSnapshotControlsExpiryNotLaterUserDefaults() async throws {
        let pets = Self.profileRecord(Self.profileA, alias: "tg_pets_v2")
        let minutesBox = MutableBox(15)
        let h = BrokerHarness(
            profiles: { @Sendable in [pets] },
            r2Minutes: { @Sendable in minutesBox.value }
        )
        let first = try await h.awsCredential().get()
        #expect(h.authorizer.requests[0].ttlMinutes == 15)
        let grantExpiry = h.clock.start.addingTimeInterval(15 * 60)
        #expect(first.grantExpiresAt == grantExpiry)
        #expect(first.credential.expiration == grantExpiry)

        minutesBox.value = 1
        let second = try await h.awsCredential().get()
        #expect(h.authorizer.callCount == 1, "live grant keeps the approval snapshot")
        #expect(second.credential == first.credential)
        #expect(second.grantExpiresAt == grantExpiry)

        h.clock.advance(seconds: 15 * 60 + 1)
        _ = try await h.awsCredential().get()
        #expect(h.authorizer.callCount == 2, "after expiresAt a new sheet is required")
        #expect(h.authorizer.requests[1].ttlMinutes == 1)
    }

    @Test func r2ResolveRefusals() async {
        let missing = BrokerHarness()
        let none = await missing.awsCredential()
        #expect(none.failure?.code == .notConfigured)
        #expect(none.failure?.message.contains("Settings › Sources") == true)
        #expect(missing.authorizer.callCount == 0)

        let two = BrokerHarness(profiles: { @Sendable in
            [Self.profileRecord(Self.profileA), Self.profileRecord(Self.profileB, alias: "other")]
        })
        let ambiguous = await two.awsCredential()
        #expect(ambiguous.failure?.code == .badRequest)
        #expect(ambiguous.failure?.message.contains("catalog") == true)
        #expect(two.authorizer.callCount == 0)

        let one = BrokerHarness(profiles: { @Sendable in [Self.profileRecord(Self.profileA)] })
        let unknown = await one.awsCredential(profile: "no-such")
        #expect(unknown.failure?.code == .badRequest)
        #expect(unknown.failure?.message.contains("no-such") == true)
        #expect(one.authorizer.callCount == 0)
    }

    @Test func r2NonBiometricUnlockIsNoBiometryAndNoGrant() async throws {
        let profiles = { @Sendable in [Self.profileRecord(Self.profileA)] }
        for script in [FakeAuthorizer.Script.steps([.phoneUnlock]), .steps([.approvalOnly])] {
            let h = BrokerHarness(script: script, profiles: profiles)
            let result = await h.awsCredential()
            #expect(result.failure?.code == .noBiometry)
            #expect(result.failure?.message.contains("Touch ID") == true)
            #expect(await h.broker.snapshot().grants.isEmpty)
            #expect(h.r2Secrets.loads == 0)
            #expect(h.r2Minters.all.isEmpty)
        }
    }

    @Test func r2CatalogStatusAndAuditVerb() async throws {
        let pets = Self.profileRecord(Self.profileA, alias: "tg_pets_v2")
        let h = BrokerHarness(profiles: { @Sendable in [pets] })
        let handler = BrokerRequestHandler(broker: h.broker)
        _ = try await h.awsCredential().get()

        let catalog = await handler.handle(AgentRequest(id: "c306", op: AgentOp.catalog), from: BrokerTests.claudePeer)
        guard case .object(let catalogObject)? = catalog.result,
              case .array(let r2List)? = catalogObject["r2"],
              case .object(let profile)? = r2List.first
        else {
            Issue.record("unexpected catalog \(catalog)")
            return
        }
        #expect(Set(profile.keys) == ["id", "alias", "uid", "accessKeyId"])
        #expect(profile["id"] == .string(pets.id.uuidString.lowercased()))
        #expect(profile["alias"] == .string("tg_pets_v2"))
        #expect(profile["uid"] == .string("aws_333333"))
        #expect(profile["accessKeyId"] == .string("CATALOGKEYID"))
        #expect(profile["account_id"] == nil)
        #expect(profile["bucket"] == nil)
        let catalogText = String(decoding: try AgentJSONCoding.encode(catalog.result!), as: UTF8.self)
        #expect(!catalogText.contains("AKIA"))
        #expect(!catalogText.contains("secret"))

        let status = await handler.handle(AgentRequest(id: "s306", op: AgentOp.status), from: BrokerTests.claudePeer)
        guard case .object(let statusObject)? = status.result,
              case .array(let grants)? = statusObject["grants"],
              case .object(let grant)? = grants.first
        else {
            Issue.record("unexpected status \(status)")
            return
        }
        #expect(grant["provider"] == .string("r2"))
        #expect(grant["owner"] == .string("tg_pets_v2"))
        #expect(grant["repositories"] == .array([]))
        #expect(grant["permissions"] == .object([:]))

        let audit = try #require(h.audit.records.first)
        #expect(audit.provider == .r2)
        #expect(UnifiedLogAuditSink.message(for: audit).hasPrefix("aws-credential served:"))
        #expect(!String(describing: audit).contains("AKIA"))
        #expect(audit.awsUID == "aws_333333")
        #expect(UnifiedLogAuditSink.message(for: audit).contains(" uid=aws_333333"))
    }

    @Test func r2ResolvesByUidAndRefusesUnknownOrDuplicateUid() async throws {
        let pets = Self.profileRecord(Self.profileA, alias: "tg_pets_v2")
        let other = Self.profileRecord(Self.profileB, alias: "other")
        let h = BrokerHarness(profiles: { @Sendable in [pets, other] })

        let reply = try await h.awsCredential(uid: other.uid).get()
        #expect(reply.profileID == other.id)
        #expect(reply.uid == other.uid)
        #expect(reply.alias == "other")
        #expect(h.authorizer.requests[0].r2Alias == "other")
        let recent = await h.broker.snapshot().recentRequests
        #expect(recent.first?.target == "other")

        let missing = await h.awsCredential(uid: "aws_ffffff")
        #expect(missing.failure?.code == .notFound)
        let wrongCase = await h.awsCredential(uid: other.uid.uppercased())
        #expect(wrongCase.failure?.code == .notFound)

        // Two profiles with the same uid: never resolved to the first hit.
        let twin = R2ProfileRecord(
            id: UUID(uuidString: "33333333-9999-5555-6666-777777777777")!,
            alias: "twin",
            keychainAccount: R2ProfileRecord.keychainAccount(
                for: UUID(uuidString: "33333333-9999-5555-6666-777777777777")!
            ),
            importedAt: Date(timeIntervalSince1970: 1_800_000_000)
        )
        let dup = BrokerHarness(profiles: { @Sendable in [pets, twin] })
        let ambiguous = await dup.awsCredential(uid: pets.uid)
        #expect(ambiguous.failure?.code == .badRequest)
        #expect(dup.authorizer.callCount == 0)
    }

    @Test func r2ReplyJSONCarriesProfileAndUidAndTheViewsAreCutFromIt() async throws {
        let pets = Self.profileRecord(Self.profileA, alias: "tg_pets_v2")
        let h = BrokerHarness(profiles: { @Sendable in [pets] })
        let reply = try await h.awsCredential().get()
        guard case .object(let wire) = reply.json else {
            Issue.record("not an object")
            return
        }
        #expect(wire["Profile"] == .string("tg_pets_v2"))
        #expect(wire["Uid"] == .string("aws_333333"))
        // `aws-credential` prints the credential_process keys only.
        let printed = try #require(AwsCredentialWire.credentialProcessObject(from: reply.json))
        guard case .object(let object) = printed else {
            Issue.record("not an object")
            return
        }
        #expect(Set(object.keys) == ["Version", "AccessKeyId", "SecretAccessKey", "Expiration"])
        let mcp = try #require(AwsCredentialWire.mcpReply(from: reply.json))
        guard case .object(let fields) = mcp else {
            Issue.record("not an object")
            return
        }
        #expect(fields["profile"] == .string("tg_pets_v2"))
        #expect(fields["uid"] == .string("aws_333333"))
        #expect(fields["session_token"] == nil)
    }

    @Test func tamperedR2BlobIsDeniedAndUntamperedIssues() async throws {
        let shown = Self.profileRecord(
            Self.profileB,
            alias: "staging"
        )
        let tampered = BrokerHarness(profiles: { @Sendable in [shown] })
        tampered.r2Secrets.pin(
            try FakeR2SecretSource.credential(
                alias: "prod"
            )
        )
        let denied = await tampered.awsCredential(profile: shown.id.uuidString)
        #expect(denied.failure?.code == .denied)
        #expect(await tampered.broker.snapshot().grants.isEmpty)
        #expect(tampered.r2Minters.all.isEmpty)
        #expect(tampered.r2Secrets.loads == 1)

        let untampered = BrokerHarness(profiles: { @Sendable in [shown] })
        let reply = try await untampered.awsCredential().get()
        #expect(reply.profileID == shown.id)
        #expect(reply.alias == "staging")
        #expect(untampered.r2Minters.all.count == 1)
    }

    @Test func r2EndForProfileEndsLiveGrantAndNextNeedsSheet() async throws {
        let pets = Self.profileRecord(Self.profileA, alias: "tg_pets_v2")
        let h = BrokerHarness(profiles: { @Sendable in [pets] })
        _ = try await h.awsCredential().get()
        #expect(h.authorizer.callCount == 1)
        await h.broker.endGrants(forR2Profile: pets.id)
        try await eventually { h.r2Minters.endCallCount == 1 }
        #expect(await h.broker.snapshot().grants.isEmpty)
        _ = try await h.awsCredential().get()
        #expect(h.authorizer.callCount == 2)
    }

    private static func firstR2GrantID(_ h: BrokerHarness) -> UUID {
        h.audit.records.first { $0.provider == .r2 }?.grantID ?? UUID()
    }

    static let profileA = UUID(uuidString: "33333333-4444-5555-6666-777777777777")!
    static let profileB = UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-222222222200")!

    static func profileRecord(
        _ id: UUID,
        alias: String = "tg_pets_v2"
    ) -> R2ProfileRecord {
        R2ProfileRecord(
            id: id,
            alias: alias,
            keychainAccount: R2ProfileRecord.keychainAccount(for: id),
            importedAt: Date(timeIntervalSince1970: 1_800_000_000),
            accessKeyId: "CATALOGKEYID"
        )
    }
}

private extension Result {
    var failure: Failure? {
        if case .failure(let failure) = self { return failure }
        return nil
    }
}
