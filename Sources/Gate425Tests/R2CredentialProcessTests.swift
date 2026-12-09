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
        let handed = try await minter.temporaryCredential()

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
        let first = try await minter.temporaryCredential()
        let second = try await minter.temporaryCredential()
        #expect(first == second)
        #expect(first.accessKeyId == "AKIAFIXTURE")
        #expect(first.secretAccessKey == "fixture-parent-secret")
        await minter.endGrant()
        await #expect(throws: R2ProviderError.grantEnded) {
            _ = try await minter.temporaryCredential()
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
