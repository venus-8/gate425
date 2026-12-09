import LocalAuthentication
import XCTest
@testable import Gate425

/// The iPhone approver's byte-level contract.
@MainActor
final class ApprovalProtocolTests: XCTestCase {
    private let goldenID = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
    private let issued: UInt64 = 1_800_000_000

    private func goldenRequest(window: UInt64 = 120) -> ApprovalRequest {
        ApprovalRequest.make(
            requestID: goldenID,
            macID: "mac",
            databaseName: "Sample.psum",
            requester: "psumo pid 1",
            reason: "read",
            ttlMinutes: 240,
            now: Date(timeIntervalSince1970: TimeInterval(issued)),
            window: window,
            nonce: Data(repeating: 0x07, count: 32)
        )
    }

    private func approver(_ signer: SoftwareApprovalSigner) -> PairedApprover {
        PairedApprover(
            approverID: UUID(), deviceName: "Test phone", publicKeyX963: signer.publicKeyX963, pairedAt: Date()
        )
    }

    // MARK: - Canonical encoding

    func testCanonicalRoundTrip() throws {
        let request = goldenRequest()
        let decoded = try ApprovalRequest(canonical: request.canonicalBytes())
        XCTAssertEqual(decoded, request)
    }

    func testTrailingByteIsRejected() {
        var bytes = goldenRequest().canonicalBytes()
        bytes.append(0)
        XCTAssertThrowsError(try ApprovalRequest(canonical: bytes)) {
            XCTAssertEqual($0 as? ApprovalRequest.InvalidRequest, .malformed(.trailingBytes))
        }
    }

    func testTruncatedBytesAreRejected() {
        let bytes = goldenRequest().canonicalBytes()
        XCTAssertThrowsError(try ApprovalRequest(canonical: bytes.dropLast())) {
            XCTAssertEqual($0 as? ApprovalRequest.InvalidRequest, .malformed(.truncated))
        }
        XCTAssertThrowsError(try ApprovalRequest(canonical: Data()))
    }

    func testVersionTwoIsRejected() {
        var bytes = goldenRequest().canonicalBytes()
        XCTAssertEqual(bytes[4], 1, "the version byte follows its 4-byte length")
        bytes[4] = 2
        XCTAssertThrowsError(try ApprovalRequest(canonical: bytes)) {
            XCTAssertEqual($0 as? ApprovalRequest.InvalidRequest, .unsupportedVersion(2))
        }
    }

    func testOverlongWindowIsRejected() {
        var bytes = goldenRequest().canonicalBytes()
        // expiresAt is the last field: replace its 8 bytes with issuedAt + 121.
        var longer = (issued + 121).bigEndian
        bytes.replaceSubrange(bytes.count - 8..<bytes.count, with: withUnsafeBytes(of: &longer) { Data($0) })
        XCTAssertThrowsError(try ApprovalRequest(canonical: bytes)) {
            XCTAssertEqual($0 as? ApprovalRequest.InvalidRequest, .badWindow)
        }
    }

    func testTruncationNeverSplitsAUTF8Scalar() throws {
        XCTAssertEqual(ApprovalCanonical.truncated("éééé", maximumBytes: 5), "éé")
        XCTAssertEqual(ApprovalCanonical.truncated("abc", maximumBytes: 5), "abc")
        let long = String(repeating: "é", count: 300)
        let request = ApprovalRequest.make(
            macID: "mac", databaseName: long, requester: "r", reason: "", ttlMinutes: 1, now: Date()
        )
        XCTAssertEqual(request.databaseName.utf8.count, 256)
        XCTAssertNoThrow(try ApprovalRequest(canonical: request.canonicalBytes()))
    }

    // MARK: - Binding code

    func testBindingCodeIsStableForAFixedRequest() {
        let canonical = goldenRequest().canonicalBytes()
        XCTAssertEqual(ApprovalCrypto.bindingCode(canonical: canonical), "JMM-RKP")
        XCTAssertEqual(ApprovalCrypto.bindingCode(canonical: canonical), "JMM-RKP")
    }

    func testBindingCodeChangesWithTheRequest() {
        let other = ApprovalRequest.make(
            requestID: goldenID, macID: "mac", databaseName: "Other.psum", requester: "psumo pid 1",
            reason: "read", ttlMinutes: 240, now: Date(timeIntervalSince1970: TimeInterval(issued)),
            nonce: Data(repeating: 0x07, count: 32)
        )
        XCTAssertNotEqual(
            ApprovalCrypto.bindingCode(canonical: other.canonicalBytes()),
            ApprovalCrypto.bindingCode(canonical: goldenRequest().canonicalBytes())
        )
    }

    // MARK: - Pending table

    private func settle(
        _ table: ApprovalPendingTable, request: ApprovalRequest, signer: SoftwareApprovalSigner,
        approver: PairedApprover, decision: ApprovalDecision, signedFor: ApprovalDecision? = nil,
        approverID: UUID? = nil, now: UInt64? = nil
    ) throws -> ApprovalPendingTable.Outcome {
        let canonical = request.canonicalBytes()
        let signature = try signer.sign(canonical: canonical, decision: signedFor ?? decision, context: LAContext())
        return table.settle(
            ApprovalVerdictMessage(
                requestID: request.requestID, decision: decision,
                approverID: approverID ?? approver.approverID, signature: signature
            ),
            approvers: [approver],
            now: Date(timeIntervalSince1970: TimeInterval(now ?? issued + 5))
        )
    }

    func testValidApprovalIsApproved() throws {
        let signer = SoftwareApprovalSigner()
        let approver = approver(signer)
        let table = ApprovalPendingTable()
        let request = goldenRequest()
        _ = table.register(request)
        XCTAssertEqual(
            try settle(table, request: request, signer: signer, approver: approver, decision: .approve),
            .approved(approverID: approver.approverID)
        )
    }

    func testReplayIsUnknownRequest() throws {
        let signer = SoftwareApprovalSigner()
        let approver = approver(signer)
        let table = ApprovalPendingTable()
        let request = goldenRequest()
        _ = table.register(request)
        _ = try settle(table, request: request, signer: signer, approver: approver, decision: .approve)
        XCTAssertEqual(
            try settle(table, request: request, signer: signer, approver: approver, decision: .approve),
            .rejected(.unknownRequest)
        )
    }

    func testDenySignaturePresentedAsApproveIsBadSignature() throws {
        let signer = SoftwareApprovalSigner()
        let approver = approver(signer)
        let table = ApprovalPendingTable()
        let request = goldenRequest()
        _ = table.register(request)
        XCTAssertEqual(
            try settle(table, request: request, signer: signer, approver: approver, decision: .approve, signedFor: .deny),
            .rejected(.badSignature)
        )
    }

    func testExpiredRequestIsRejected() throws {
        let signer = SoftwareApprovalSigner()
        let approver = approver(signer)
        let table = ApprovalPendingTable()
        let request = goldenRequest()
        _ = table.register(request)
        XCTAssertEqual(
            try settle(table, request: request, signer: signer, approver: approver, decision: .approve, now: issued + 121),
            .rejected(.expired)
        )
    }

    func testUnknownApproverIsRejected() throws {
        let signer = SoftwareApprovalSigner()
        let approver = approver(signer)
        let table = ApprovalPendingTable()
        let request = goldenRequest()
        _ = table.register(request)
        XCTAssertEqual(
            try settle(table, request: request, signer: signer, approver: approver, decision: .approve, approverID: UUID()),
            .rejected(.unknownApprover)
        )
    }

    func testSignatureByAnotherKeyIsBadSignature() throws {
        let paired = SoftwareApprovalSigner()
        let attacker = SoftwareApprovalSigner()
        let approver = approver(paired)
        let table = ApprovalPendingTable()
        let request = goldenRequest()
        _ = table.register(request)
        XCTAssertEqual(
            try settle(table, request: request, signer: attacker, approver: approver, decision: .approve),
            .rejected(.badSignature)
        )
    }

    func testDenyNeedsNoSignature() {
        let table = ApprovalPendingTable()
        let request = goldenRequest()
        _ = table.register(request)
        let outcome = table.settle(
            ApprovalVerdictMessage(requestID: request.requestID, decision: .deny, approverID: UUID(), signature: nil),
            approvers: [], now: Date(timeIntervalSince1970: TimeInterval(issued + 1))
        )
        XCTAssertEqual(outcome, .denied)
    }

    func testEnvelopeVersionTwoIsRequiredSinceTheAuthenticatedLink() throws {
        // A version-1 phone could not finish the TLS-PSK handshake anyway; its frames
        // are refused before any field is read.
        var decoder = ApprovalFraming.Decoder()
        let older = Data(#"{"v":1,"type":"attach"}"#.utf8)
        var frame = withUnsafeBytes(of: UInt32(older.count).bigEndian) { Data($0) }
        frame.append(older)
        XCTAssertThrowsError(try decoder.append(frame)) {
            XCTAssertEqual($0 as? ApprovalFraming.FramingError, .unsupportedVersion)
        }
        XCTAssertEqual(ApprovalEnvelope.currentVersion, 2)
    }
}
