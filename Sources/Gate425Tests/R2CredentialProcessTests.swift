import Foundation
import Testing
@testable import Gate425

struct R2CredentialProcessTests {
    @Test func credentialProcessJSONIsParentFieldsOnly() async throws {
        let credential = try R2Fixture.credential(
            accessKeyId: "AKIAPARENT",
            secret: "parent-hmac-secret",
            alias: "tg_pets_v2"
        )
        defer { credential.wipeSecret() }
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let expiresAt = now.addingTimeInterval(15 * 60)
        let clock = R2TestClock(date: now)
        let minter = R2CredentialMinter(credential: credential, clock: clock, grantEndsAt: expiresAt)
        let handed = try await minter.temporaryCredential(grantEndsAt: expiresAt)

        #expect(handed.accessKeyId == "AKIAPARENT")
        #expect(handed.secretAccessKey == "parent-hmac-secret")
        #expect(handed.expiration == Date(timeIntervalSince1970: 1_700_000_900))

        let json = handed.credentialProcessJSON
        guard case .object(let object) = json else {
            Issue.record("expected object")
            return
        }
        #expect(Set(object.keys) == ["Version", "AccessKeyId", "SecretAccessKey", "Expiration"])
        #expect(object["Version"] == .number(1))
        #expect(object["AccessKeyId"] == .string("AKIAPARENT"))
        #expect(object["SecretAccessKey"] == .string("parent-hmac-secret"))
        #expect(object["Expiration"] == .string(handed.expiration.formatted(.iso8601)))
        #expect(object["SessionToken"] == nil)
        let encoded = String(decoding: try AgentJSONCoding.encode(json), as: UTF8.self)
        #expect(!encoded.contains("SessionToken"))
        #expect(!String(describing: handed).contains("parent-hmac-secret"))
    }

    @Test func minterCachesUntilEndGrant() async throws {
        let credential = try R2Fixture.credential()
        let clock = R2TestClock(date: Date(timeIntervalSince1970: 1_700_000_000))
        let ends = Date(timeIntervalSince1970: 1_700_000_900)
        let minter = R2CredentialMinter(credential: credential, clock: clock, grantEndsAt: ends)
        let first = try await minter.temporaryCredential(grantEndsAt: ends)
        let second = try await minter.temporaryCredential(grantEndsAt: ends)
        #expect(first == second)
        #expect(first.accessKeyId == "AKIAFIXTURE")
        #expect(first.secretAccessKey == "fixture-parent-secret")
        await minter.endGrant()
        await #expect(throws: R2ProviderError.grantEnded) {
            _ = try await minter.temporaryCredential(grantEndsAt: ends)
        }
    }

    /// #375: the broker extends a live grant and passes its current end on every call. The minter
    /// was built with the original end and cached its credential with that `Expiration`, so after
    /// an extension `aws_credential` returned an `Expiration` in the past under a live grant.
    @Test func minterFollowsBrokerGrantEndAfterExtension() async throws {
        let credential = try R2Fixture.credential()
        let start = Date(timeIntervalSince1970: 1_700_000_000)
        let clock = R2TestClock(date: start)
        let originalEnd = start.addingTimeInterval(3600)
        let extendedEnd = start.addingTimeInterval(4 * 3600)
        let minter = R2CredentialMinter(credential: credential, clock: clock, grantEndsAt: originalEnd)
        let first = try await minter.temporaryCredential(grantEndsAt: originalEnd)
        #expect(first.expiration == originalEnd)

        let extended = try await minter.temporaryCredential(grantEndsAt: extendedEnd)
        #expect(extended.expiration == extendedEnd)
        #expect(extended.accessKeyId == first.accessKeyId)
        #expect(extended.secretAccessKey == first.secretAccessKey)

        // A smaller end passed later never shrinks the minter's end.
        let later = try await minter.temporaryCredential(grantEndsAt: originalEnd)
        #expect(later.expiration == extendedEnd)

        await minter.endGrant()
        await #expect(throws: R2ProviderError.grantEnded) {
            _ = try await minter.temporaryCredential(grantEndsAt: extendedEnd.addingTimeInterval(3600))
        }
    }
}

private final class R2TestClock: GitHubClock, @unchecked Sendable {
    private let lock = NSLock()
    private var date: Date

    init(date: Date) {
        self.date = date
    }

    func now() -> Date {
        lock.withLock { date }
    }
}
