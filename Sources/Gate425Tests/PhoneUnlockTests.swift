import CryptoKit
import LocalAuthentication
import XCTest
@testable import Gate425

/// "Unlock a locked database with the iPhone": the byte
/// layouts against golden vectors computed by an independent implementation (Python
/// `cryptography`, see the `vectors` comment below), round trips with software keys, the
/// and pending-table rules. Mac-flow tests that need PhoneApprovalCoordinator are omitted.
@MainActor
final class PhoneUnlockTests: XCTestCase {
    // MARK: - Golden inputs
    //
    // The expected hex below came from Python's `cryptography` 50 (a second implementation of
    // P-256 ECDH, HKDF-SHA256 and AES-GCM), fed the same scalars, salt, nonces and field layout.
    // moved `requester` and `reason` into the canonical (version 2);
    // same script reproduced the version-1 vectors byte for byte before producing these.
    // Private scalars: E = 0x11…11, phone = 0x22…22, T = 0x33…33, R = 0x44…44 (32 bytes each).

    private func scalar(_ byte: UInt8) -> P256.KeyAgreement.PrivateKey {
        try! P256.KeyAgreement.PrivateKey(rawRepresentation: Data(repeating: byte, count: 32))
    }

    private let databaseID = "6F9619FF-8B86-D011-B42D-00C04FC964FF"
    private let approverID = UUID(uuidString: "00000000-0000-0000-0000-0000000000AA")!
    private let requestID = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
    private let salt = Data(repeating: 0x55, count: 32)
    private let secret = Data("correct horse battery staple".utf8)
    private let issued: UInt64 = 1_800_000_000

    private let goldenKEK = "1632e7d37c8c516220192df33ab1f2844fd40e1f4b1bafee60a65a41835ef3a5"
    private let goldenSealed = "666666666666666666666666c22a6a1cdb0b48849ca71e192285495f542674c0a12601aba9f8a6bb515af0650c359cd0689a4a4a3e447f98"
    private let goldenCanonicalSHA256 = "39f39b7b9b1a7a12feaf32774bdc77026635b70c620b03b5d6f6cf365c392a96"
    private let goldenResponse = "000000410451a7580833898ea1b183cbd7350a4099078c6ef1c1e18e970cd7683035f25e7d0110522712b0b5a7cff081685486984a94e6831edac46e7360fa9d834a7a81a10000003c77777777777777777777777730008cbb150cc67d1c7bb919e539498be16655057110ea3bac058504c3fdfe2eda3373316b631feddfed026502efa094"

    private func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

    private func goldenEnrollment() throws -> PhoneUnlockEnrollment {
        try PhoneUnlockCrypto.enroll(
            secret: secret, databaseID: databaseID, approverID: approverID,
            phoneAgreementPublicKey: scalar(0x22).publicKey.x963Representation,
            now: Date(timeIntervalSince1970: 0), ephemeral: scalar(0x11), salt: salt,
            nonce: try AES.GCM.Nonce(data: Data(repeating: 0x66, count: 12))
        )
    }

    private func goldenRequest(responseKey: P256.KeyAgreement.PrivateKey? = nil) -> UnlockRequest {
        UnlockRequest.make(
            requestID: requestID, macID: "mac", databaseName: "Sample.psum",
            requester: "psumo pid 42", reason: "Привет, rotate the key", databaseID: databaseID,
            approverID: approverID, enrollmentPublicKey: scalar(0x11).publicKey.x963Representation,
            salt: salt, responsePublicKey: (responseKey ?? scalar(0x44)).publicKey.x963Representation,
            now: Date(timeIntervalSince1970: TimeInterval(issued)), nonce: Data(repeating: 0x07, count: 32)
        )
    }

    // MARK: - Golden vectors

    func testKEKMatchesTheGoldenVector() throws {
        let shared = try scalar(0x22).sharedSecretFromKeyAgreement(with: scalar(0x11).publicKey)
        let kek = PhoneUnlockCrypto.kek(
            sharedSecret: shared, salt: salt, databaseID: databaseID, approverID: approverID,
            enrollmentPublicKey: scalar(0x11).publicKey.x963Representation,
            phoneAgreementPublicKey: scalar(0x22).publicKey.x963Representation
        )
        XCTAssertEqual(kek.withUnsafeBytes { hex(Data($0)) }, goldenKEK)
    }

    func testEnrollmentMatchesTheGoldenVector() throws {
        let enrollment = try goldenEnrollment()
        XCTAssertEqual(hex(enrollment.sealedSecret), goldenSealed)
        XCTAssertEqual(enrollment.enrollmentPublicKey, scalar(0x11).publicKey.x963Representation)
        XCTAssertEqual(enrollment.salt, salt)
    }

    func testUnlockCanonicalMatchesTheGoldenVectorAndRoundTrips() throws {
        let canonical = goldenRequest().canonicalBytes()
        XCTAssertEqual(hex(Data(SHA256.hash(data: canonical))), goldenCanonicalSHA256)
        XCTAssertEqual(try UnlockRequest(canonical: canonical), goldenRequest())
    }

    func testResponseMatchesTheGoldenVectorAndOpensOnTheMac() throws {
        let request = goldenRequest()
        let canonical = request.canonicalBytes()
        let phone = SoftwareUnlockKey(privateKey: scalar(0x22))
        let response = try PhoneUnlockCrypto.response(
            to: request, canonical: canonical,
            sharedSecret: try phone.sharedSecret(withX963: request.enrollmentPublicKey, context: LAContext()),
            phoneAgreementPublicKey: phone.publicKeyX963,
            transport: scalar(0x33), nonce: try AES.GCM.Nonce(data: Data(repeating: 0x77, count: 12))
        )
        XCTAssertEqual(hex(response), goldenResponse)

        let kek = try PhoneUnlockCrypto.openResponse(response, canonical: canonical, responseKey: scalar(0x44))
        XCTAssertEqual(kek.withUnsafeBytes { hex(Data($0)) }, goldenKEK)
        XCTAssertEqual(try PhoneUnlockCrypto.openSecret(try goldenEnrollment(), kek: kek), secret)
    }

    // MARK: - Round trips and tampering (software keys)

    private struct Exchange {
        let enrollment: PhoneUnlockEnrollment
        let request: UnlockRequest
        let canonical: Data
        let responseKey: P256.KeyAgreement.PrivateKey
        let response: Data
    }

    private func exchange(enrolledFor enrolled: SoftwareUnlockKey, answeredBy phone: SoftwareUnlockKey) throws -> Exchange {
        let enrollment = try PhoneUnlockCrypto.enroll(
            secret: secret, databaseID: databaseID, approverID: approverID,
            phoneAgreementPublicKey: enrolled.publicKeyX963
        )
        let responseKey = P256.KeyAgreement.PrivateKey()
        let request = UnlockRequest.make(
            macID: "mac", databaseName: "Sample.psum", databaseID: databaseID, approverID: approverID,
            enrollmentPublicKey: enrollment.enrollmentPublicKey, salt: enrollment.salt,
            responsePublicKey: responseKey.publicKey.x963Representation, now: Date()
        )
        let canonical = request.canonicalBytes()
        let response = try PhoneUnlockCrypto.response(
            to: request, canonical: canonical,
            sharedSecret: try phone.sharedSecret(withX963: request.enrollmentPublicKey, context: LAContext()),
            phoneAgreementPublicKey: phone.publicKeyX963
        )
        return Exchange(
            enrollment: enrollment, request: request, canonical: canonical, responseKey: responseKey, response: response
        )
    }

    func testRoundTripReleasesTheSecret() throws {
        let phone = SoftwareUnlockKey()
        let x = try exchange(enrolledFor: phone, answeredBy: phone)
        let kek = try PhoneUnlockCrypto.openResponse(x.response, canonical: x.canonical, responseKey: x.responseKey)
        XCTAssertEqual(try PhoneUnlockCrypto.openSecret(x.enrollment, kek: kek), secret)
    }

    func testAnotherPhonesKeyDoesNotOpenTheRecord() throws {
        let x = try exchange(enrolledFor: SoftwareUnlockKey(), answeredBy: SoftwareUnlockKey())
        let kek = try PhoneUnlockCrypto.openResponse(x.response, canonical: x.canonical, responseKey: x.responseKey)
        XCTAssertThrowsError(try PhoneUnlockCrypto.openSecret(x.enrollment, kek: kek))
    }

    func testTamperedSealedBoxDoesNotOpen() throws {
        let phone = SoftwareUnlockKey()
        let x = try exchange(enrolledFor: phone, answeredBy: phone)
        let kek = try PhoneUnlockCrypto.openResponse(x.response, canonical: x.canonical, responseKey: x.responseKey)
        var sealed = x.enrollment.sealedSecret
        sealed[20] ^= 0x01
        let tampered = PhoneUnlockEnrollment(
            databaseID: databaseID, approverID: approverID,
            phoneAgreementPublicKey: x.enrollment.phoneAgreementPublicKey,
            enrollmentPublicKey: x.enrollment.enrollmentPublicKey, salt: x.enrollment.salt,
            sealedSecret: sealed, createdAt: x.enrollment.createdAt
        )
        XCTAssertThrowsError(try PhoneUnlockCrypto.openSecret(tampered, kek: kek))
    }

    func testRecordMovedToAnotherDatabaseDoesNotOpen() throws {
        let phone = SoftwareUnlockKey()
        let x = try exchange(enrolledFor: phone, answeredBy: phone)
        let kek = try PhoneUnlockCrypto.openResponse(x.response, canonical: x.canonical, responseKey: x.responseKey)
        let moved = PhoneUnlockEnrollment(
            databaseID: "00000000-0000-0000-0000-00000000BEEF", approverID: approverID,
            phoneAgreementPublicKey: x.enrollment.phoneAgreementPublicKey,
            enrollmentPublicKey: x.enrollment.enrollmentPublicKey, salt: x.enrollment.salt,
            sealedSecret: x.enrollment.sealedSecret, createdAt: x.enrollment.createdAt
        )
        XCTAssertThrowsError(try PhoneUnlockCrypto.openSecret(moved, kek: kek))
    }

    func testTamperedResponseDoesNotOpen() throws {
        let phone = SoftwareUnlockKey()
        let x = try exchange(enrolledFor: phone, answeredBy: phone)
        var response = x.response
        response[response.count - 1] ^= 0x01
        XCTAssertThrowsError(try PhoneUnlockCrypto.openResponse(response, canonical: x.canonical, responseKey: x.responseKey)) {
            XCTAssertEqual($0 as? PhoneUnlockCrypto.Failure, .openFailed)
        }
        XCTAssertThrowsError(try PhoneUnlockCrypto.openResponse(response.dropLast(), canonical: x.canonical, responseKey: x.responseKey)) {
            XCTAssertEqual($0 as? PhoneUnlockCrypto.Failure, .malformedResponse)
        }
    }

    func testResponseIsBoundToItsRequest() throws {
        let phone = SoftwareUnlockKey()
        let x = try exchange(enrolledFor: phone, answeredBy: phone)
        var otherCanonical = x.canonical
        otherCanonical[otherCanonical.count - 1] ^= 0x01
        XCTAssertThrowsError(try PhoneUnlockCrypto.openResponse(x.response, canonical: otherCanonical, responseKey: x.responseKey))
        XCTAssertThrowsError(
            try PhoneUnlockCrypto.openResponse(x.response, canonical: x.canonical, responseKey: P256.KeyAgreement.PrivateKey())
        )
    }

    // MARK: - Decoding

    func testKindsDispatch() throws {
        let unlock = goldenRequest().canonicalBytes()
        // The two kinds also differ in version (grant 1, unlock 2), which each decoder
        // reads first; either refusal keeps one kind from being read as the other.
        XCTAssertThrowsError(try ApprovalRequest(canonical: unlock)) {
            XCTAssertEqual($0 as? ApprovalRequest.InvalidRequest, .unsupportedVersion(2))
        }
        XCTAssertEqual(IncomingApprovalRequest(canonical: unlock), .unlock(goldenRequest()))
        let grant = ApprovalRequest.make(macID: "mac", databaseName: "d", requester: "r", reason: "", ttlMinutes: 1, now: Date())
        XCTAssertEqual(IncomingApprovalRequest(canonical: grant.canonicalBytes()), .agentGrant(grant))
        XCTAssertThrowsError(try UnlockRequest(canonical: grant.canonicalBytes())) {
            XCTAssertEqual($0 as? UnlockRequest.InvalidRequest, .unsupportedVersion(1))
        }
    }

    func testMalformedUnlockRequestsAreRejected() {
        var trailing = goldenRequest().canonicalBytes()
        trailing.append(0)
        XCTAssertThrowsError(try UnlockRequest(canonical: trailing)) {
            XCTAssertEqual($0 as? UnlockRequest.InvalidRequest, .malformed(.trailingBytes))
        }
        XCTAssertThrowsError(try UnlockRequest(canonical: goldenRequest().canonicalBytes().dropLast()))
        var badPoint = goldenRequest().canonicalBytes()
        // The enrollment key's 0x04 prefix: the request's fields up to it are fixed-width here.
        let keyStart = badPoint.firstRange(of: scalar(0x11).publicKey.x963Representation)!.lowerBound
        badPoint[keyStart] = 0x02
        XCTAssertThrowsError(try UnlockRequest(canonical: badPoint)) {
            XCTAssertEqual($0 as? UnlockRequest.InvalidRequest, .badKey)
        }
    }

    // MARK: - Pending table

    private func approver(_ signer: SoftwareApprovalSigner, id: UUID? = nil) -> PairedApprover {
        PairedApprover(
            approverID: id ?? approverID, deviceName: "Test phone", publicKeyX963: signer.publicKeyX963,
            pairedAt: Date(), agreementPublicKeyX963: SoftwareUnlockKey().publicKeyX963
        )
    }

    private func settle(
        _ table: ApprovalPendingTable, request: UnlockRequest, signature: Data?, response: Data?,
        from approverID: UUID, approvers: [PairedApprover], at time: UInt64? = nil
    ) -> ApprovalPendingTable.Outcome {
        table.settle(
            ApprovalVerdictMessage(
                requestID: request.requestID, decision: .approve, approverID: approverID,
                signature: signature, response: response
            ),
            approvers: approvers,
            now: Date(timeIntervalSince1970: TimeInterval(time ?? issued + 5))
        )
    }

    func testSignedUnlockIsApprovedOnce() throws {
        let signer = SoftwareApprovalSigner()
        let table = ApprovalPendingTable()
        let request = goldenRequest()
        let canonical = table.register(request)
        let response = Data([1, 2, 3])
        let signature = try signer.signUnlock(canonical: canonical, response: response, context: LAContext())
        let approvers = [approver(signer)]
        XCTAssertEqual(
            settle(table, request: request, signature: signature, response: response, from: approverID, approvers: approvers),
            .approved(approverID: approverID)
        )
        XCTAssertEqual(
            settle(table, request: request, signature: signature, response: response, from: approverID, approvers: approvers),
            .rejected(.unknownRequest), "replayed"
        )
    }

    func testUnlockSignatureMustCoverTheResponse() throws {
        let signer = SoftwareApprovalSigner()
        let table = ApprovalPendingTable()
        let request = goldenRequest()
        let canonical = table.register(request)
        let signature = try signer.signUnlock(canonical: canonical, response: Data([1]), context: LAContext())
        XCTAssertEqual(
            settle(table, request: request, signature: signature, response: Data([2]), from: approverID, approvers: [approver(signer)]),
            .rejected(.badSignature)
        )
    }

    func testAgentGrantSignatureDoesNotApproveAnUnlock() throws {
        let signer = SoftwareApprovalSigner()
        let table = ApprovalPendingTable()
        let request = goldenRequest()
        let canonical = table.register(request)
        let signature = try signer.sign(canonical: canonical, decision: .approve, context: LAContext())
        XCTAssertEqual(
            settle(table, request: request, signature: signature, response: Data([1]), from: approverID, approvers: [approver(signer)]),
            .rejected(.badSignature)
        )
    }

    func testUnlockFromAnotherPairedPhoneIsRejected() throws {
        let other = SoftwareApprovalSigner()
        let otherID = UUID()
        let table = ApprovalPendingTable()
        let request = goldenRequest()
        let canonical = table.register(request)
        let signature = try other.signUnlock(canonical: canonical, response: Data([1]), context: LAContext())
        XCTAssertEqual(
            settle(
                table, request: request, signature: signature, response: Data([1]), from: otherID,
                approvers: [approver(SoftwareApprovalSigner()), approver(other, id: otherID)]
            ),
            .rejected(.wrongApprover)
        )
    }

    func testExpiredUnlockIsRejected() throws {
        let signer = SoftwareApprovalSigner()
        let table = ApprovalPendingTable()
        let request = goldenRequest()
        let canonical = table.register(request)
        let signature = try signer.signUnlock(canonical: canonical, response: Data([1]), context: LAContext())
        XCTAssertEqual(
            settle(
                table, request: request, signature: signature, response: Data([1]), from: approverID,
                approvers: [approver(signer)], at: issued + 121
            ),
            .rejected(.expired)
        )
    }
}
