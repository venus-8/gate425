import XCTest
@testable import Gate425

/// Length-prefixed JSON envelopes between two Macs.
final class ApprovalFramingTests: XCTestCase {
    private func sampleRelayCall() -> ApprovalEnvelope {
        var envelope = ApprovalEnvelope(type: .relayCall)
        envelope.callID = UUID().uuidString
        envelope.relayOp = "catalog"
        envelope.relayArgs = Data((0..<200).map { UInt8($0 & 0xFF) })
        return envelope
    }

    func testRoundTripPreservesBinaryFields() throws {
        let sent = sampleRelayCall()
        var decoder = ApprovalFraming.Decoder()
        let received = try decoder.append(ApprovalFraming.encode(sent))
        XCTAssertEqual(received, [sent])
        XCTAssertEqual(received.first?.relayArgs, sent.relayArgs)
    }

    func testPingAndPongRoundTrip() throws {
        var decoder = ApprovalFraming.Decoder()
        let received = try decoder.append(
            ApprovalFraming.encode(ApprovalEnvelope(type: .ping)) + ApprovalFraming.encode(ApprovalEnvelope(type: .pong))
        )
        XCTAssertEqual(received.map(\.type), [.ping, .pong])
    }

    func testFrameLengthIsBigEndianPrefix() throws {
        let frame = try ApprovalFraming.encode(ApprovalEnvelope(type: .ping))
        let length = frame.prefix(4).reduce(0) { ($0 << 8) | Int($1) }
        XCTAssertEqual(length, frame.count - 4)
    }

    func testByteAtATimeDelivery() throws {
        let sent = sampleRelayCall()
        var decoder = ApprovalFraming.Decoder()
        var received: [ApprovalEnvelope] = []
        for byte in try ApprovalFraming.encode(sent) {
            received += try decoder.append(Data([byte]))
        }
        XCTAssertEqual(received, [sent])
    }

    func testTwoFramesInOneChunk() throws {
        let first = sampleRelayCall()
        let second = ApprovalEnvelope(type: .pong)
        var decoder = ApprovalFraming.Decoder()
        let received = try decoder.append(ApprovalFraming.encode(first) + ApprovalFraming.encode(second))
        XCTAssertEqual(received, [first, second])
    }

    func testOversizedLengthIsRejectedBeforeBuffering() {
        var decoder = ApprovalFraming.Decoder()
        XCTAssertThrowsError(try decoder.append(Data([0xFF, 0xFF, 0xFF, 0xFF]))) {
            XCTAssertEqual($0 as? ApprovalFraming.FramingError, .frameTooLarge)
        }
    }

    func testGarbageBodyIsRejected() {
        var decoder = ApprovalFraming.Decoder()
        let body = Data("not json".utf8)
        var frame = Data([0, 0, 0, UInt8(body.count)])
        frame.append(body)
        XCTAssertThrowsError(try decoder.append(frame)) {
            XCTAssertEqual($0 as? ApprovalFraming.FramingError, .malformedEnvelope)
        }
    }

    func testUnsupportedVersionIsRejected() {
        var envelope = ApprovalEnvelope(type: .ping)
        envelope.v = ApprovalEnvelope.currentVersion + 1
        var decoder = ApprovalFraming.Decoder()
        XCTAssertThrowsError(try decoder.append(ApprovalFraming.encode(envelope))) {
            XCTAssertEqual($0 as? ApprovalFraming.FramingError, .unsupportedVersion)
        }
    }

    func testEnvelopeVersionTwoIsRequiredSinceTheAuthenticatedLink() throws {
        // A version-1 peer could not finish the TLS-PSK handshake anyway; its frames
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

    func testMacMessageRoundTripsOnAPairFailureAndAnOlderMacOmitsIt() throws {
        var failure = SASPairingMessage.failure(.atCapacity).envelope
        failure.macMessage = "3 Macs are already paired."
        var decoder = ApprovalFraming.Decoder()
        let received = try decoder.append(ApprovalFraming.encode(failure))
        XCTAssertEqual(received, [failure])
        XCTAssertEqual(received.first?.macMessage, "3 Macs are already paired.")
        XCTAssertEqual(SASPairingMessage(envelope: failure), .failure(.atCapacity), "the reason still decodes beside the text")

        // An older Mac never sends the field; the same decoder reads it as absent.
        var old = ApprovalEnvelope(type: .pairFailure)
        old.failure = "pinMismatch"
        let again = try decoder.append(ApprovalFraming.encode(old))
        XCTAssertNil(again.first?.macMessage)
    }

    func testMacMessageIsSanitisedForDisplay() {
        XCTAssertNil(ApprovalMacMessage.sanitized(nil))
        XCTAssertNil(ApprovalMacMessage.sanitized("  \n\u{0007} "))
        XCTAssertEqual(ApprovalMacMessage.sanitized(" a\u{0000}b\nc "), "abc")
        XCTAssertEqual(ApprovalMacMessage.sanitized(String(repeating: "x", count: 1000))?.count, ApprovalMacMessage.maximumLength)
    }
}
