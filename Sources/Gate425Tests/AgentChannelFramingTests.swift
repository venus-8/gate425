import Foundation
import Security
import Testing
@testable import Gate425

/// The agent channel's wire format: the 4-byte big-endian length prefix, the caps, the
/// request/response codec, the error-code vocabulary and the identity constants — without a socket.
struct AgentChannelFramingTests {
    // MARK: - Length prefix

    @Test func headerIsFourBytesBigEndian() throws {
        #expect(try AgentFrame.header(payloadLength: 258, cap: 1024) == [0x00, 0x00, 0x01, 0x02])
        #expect(
            try AgentFrame.header(payloadLength: 0x0001_0203, cap: Int(UInt32.max))
                == [0x00, 0x01, 0x02, 0x03]
        )
    }

    @Test func encodePrefixesThePayload() throws {
        let payload = Data(#"{"a":1}"#.utf8)
        let frame = try AgentFrame.encode(payload, cap: 64)
        #expect([UInt8](frame.prefix(4)) == [0, 0, 0, 7])
        #expect(frame.dropFirst(4) == payload)
    }

    @Test func payloadLengthReadsBigEndian() throws {
        #expect(try AgentFrame.payloadLength(header: Data([0, 0, 1, 2]), cap: 1024) == 258)
    }

    @Test func payloadLengthAcceptsExactlyTheCapAndRejectsOneMore() throws {
        let cap = AgentFrame.requestCap
        #expect(try AgentFrame.payloadLength(header: Data(Self.bigEndian(cap)), cap: cap) == cap)
        #expect(throws: AgentChannelError.frameTooLarge(length: cap + 1, cap: cap)) {
            try AgentFrame.payloadLength(header: Data(Self.bigEndian(cap + 1)), cap: cap)
        }
    }

    @Test func payloadLengthRejectsTheLargestPossiblePrefix() {
        #expect(throws: AgentChannelError.frameTooLarge(length: Int(UInt32.max), cap: AgentFrame.responseCap)) {
            try AgentFrame.payloadLength(header: Data([0xFF, 0xFF, 0xFF, 0xFF]), cap: AgentFrame.responseCap)
        }
    }

    @Test func zeroLengthFrameIsRejectedBothWays() {
        #expect(throws: AgentChannelError.emptyFrame) {
            try AgentFrame.payloadLength(header: Data([0, 0, 0, 0]), cap: 64)
        }
        #expect(throws: AgentChannelError.emptyFrame) {
            try AgentFrame.encode(Data(), cap: 64)
        }
    }

    @Test func encodeRefusesAPayloadOverTheCap() {
        #expect(throws: AgentChannelError.frameTooLarge(length: 65, cap: 64)) {
            try AgentFrame.encode(Data(count: 65), cap: 64)
        }
    }

    @Test func capsMatchThePlan() {
        #expect(AgentFrame.requestCap == 64 * 1024)
        #expect(AgentFrame.responseCap == 1024 * 1024)
        #expect(AgentFrame.maximumResponseCap == 1024 * 1024)
        #expect(AgentFrame.maximumResponseCap == AgentFrame.responseCap)
    }

    // MARK: - Frame reads over a scripted stream

    @Test func readFrameReturnsThePayload() throws {
        let payload = Data(#"{"op":"ping"}"#.utf8)
        let stream = ScriptedByteStream(try AgentFrame.encode(payload, cap: 1024))
        #expect(try AgentFrameIO.readFrame(from: stream, cap: 1024, deadline: Self.farDeadline) == payload)
    }

    @Test func readFrameReadsTwoFramesBackToBack() throws {
        var bytes = try AgentFrame.encode(Data("[1]".utf8), cap: 64)
        bytes.append(try AgentFrame.encode(Data("[22]".utf8), cap: 64))
        let stream = ScriptedByteStream(bytes)
        #expect(try AgentFrameIO.readFrame(from: stream, cap: 64, deadline: Self.farDeadline) == Data("[1]".utf8))
        #expect(try AgentFrameIO.readFrame(from: stream, cap: 64, deadline: Self.farDeadline) == Data("[22]".utf8))
    }

    @Test func closeAtAFrameBoundaryIsAnOrderlyEnd() {
        #expect(throws: AgentChannelError.endOfStream(receivedBytes: 0)) {
            try AgentFrameIO.readFrame(from: ScriptedByteStream(Data()), cap: 64, deadline: Self.farDeadline)
        }
    }

    @Test func shortHeaderIsATruncatedFrame() {
        #expect(throws: AgentChannelError.truncatedFrame) {
            try AgentFrameIO.readFrame(from: ScriptedByteStream(Data([0, 0])), cap: 64, deadline: Self.farDeadline)
        }
    }

    @Test func shortPayloadIsATruncatedFrame() {
        let stream = ScriptedByteStream(Data([0, 0, 0, 10]) + Data("abc".utf8))
        #expect(throws: AgentChannelError.truncatedFrame) {
            try AgentFrameIO.readFrame(from: stream, cap: 64, deadline: Self.farDeadline)
        }
    }

    /// The cap is enforced on the header: an oversized announcement costs four bytes of reading,
    /// never an allocation of the announced size.
    @Test func oversizedFrameIsRejectedAfterReadingOnlyTheHeader() {
        let stream = ScriptedByteStream(Data(Self.bigEndian(1_000_000)) + Data(count: 100))
        #expect(throws: AgentChannelError.frameTooLarge(length: 1_000_000, cap: AgentFrame.requestCap)) {
            try AgentFrameIO.readFrame(from: stream, cap: AgentFrame.requestCap, deadline: Self.farDeadline)
        }
        #expect(stream.bytesRead == 4)
    }

    @Test func writeFrameWritesHeaderAndPayload() throws {
        let stream = ScriptedByteStream(Data())
        try AgentFrameIO.writeFrame(Data("{}".utf8), to: stream, cap: 64, deadline: Self.farDeadline)
        #expect(stream.written == Data([0, 0, 0, 2]) + Data("{}".utf8))
    }

    // MARK: - JSON codec

    @Test func requestCarriesTheProtocolVersion() throws {
        let data = try AgentJSONCoding.encode(AgentRequest(id: "r1", op: "ping"))
        let object = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(object["v"] as? Int == 1)
        #expect(object["id"] as? String == "r1")
        #expect(object["op"] as? String == "ping")
        #expect(object["db"] == nil)
        #expect(Set(object.keys) == ["v", "id", "op"])
    }

    @Test func responsesCarryTheProtocolVersion() throws {
        for response in [
            AgentResponse.success(id: "a", result: AgentOp.pingResult),
            AgentResponse.failure(id: nil, code: .unverifiedPeer, message: "no"),
        ] {
            let object = try #require(
                JSONSerialization.jsonObject(with: AgentJSONCoding.encode(response)) as? [String: Any]
            )
            #expect(object["v"] as? Int == 1)
        }
    }

    @Test func failureWireShape() throws {
        let data = try AgentJSONCoding.encode(AgentResponse.failure(id: "x", code: .appNotRunning, message: "m"))
        #expect(
            String(decoding: data, as: UTF8.self)
                == #"{"error":{"code":"app_not_running","message":"m"},"id":"x","ok":false,"v":1}"#
        )
    }

    @Test func jsonValueRoundTripKeepsBooleansAndNumbersApart() throws {
        let value: AgentJSON = .object([
            "t": .bool(true),
            "one": .number(1),
            "s": .string("x"),
            "n": .null,
            "a": .array([.bool(false), .number(2.5)]),
        ])
        let decoded = try AgentJSONCoding.decode(AgentJSON.self, from: AgentJSONCoding.encode(value))
        #expect(decoded == value)
        #expect(try AgentJSONCoding.decode(AgentJSON.self, from: Data("true".utf8)) == .bool(true))
        #expect(try AgentJSONCoding.decode(AgentJSON.self, from: Data("1".utf8)) == .number(1))
    }

    /// A `db` member, and any other key this build does not decode, is ignored. The sibling's
    /// decoder does the same with a key it does not know; `db` is not a field here.
    @Test func requestCarryingADbFieldIsDecodedLikeAnUnknownField() throws {
        let data = Data(
            #"{"v":1,"id":"r1","op":"github_token","db":"vault.kdbx","args":{"owner":"o"},"nope":1}"#.utf8
        )
        let decoded = try AgentJSONCoding.decode(AgentRequest.self, from: data)
        #expect(decoded == AgentRequest(id: "r1", op: "github_token", args: ["owner": .string("o")]))
    }

    @Test func unknownOpIsRejected() {
        let rejected = AgentOp.rejection(for: AgentRequest(id: "abc", op: "dump_everything"))
        #expect(rejected?.error?.knownCode == .badRequest)
        #expect(rejected?.error?.code == "bad_request")
        #expect(rejected?.id == "abc")
        #expect(rejected?.ok == false)
        #expect(rejected?.error?.message == "Unknown op.")
        #expect(AgentOp.rejection(for: AgentRequest(id: "abc", op: AgentOp.ping)) == nil)
        #expect(AgentOp.rejection(for: AgentRequest(id: "abc", op: AgentOp.status)) == nil)
        #expect(AgentOp.rejection(for: AgentRequest(id: "abc", op: AgentOp.catalog)) == nil)
        #expect(AgentOp.rejection(for: AgentRequest(id: "abc", op: AgentOp.githubToken)) == nil)
    }

    /// `known` is written out beside `AgentOp.Case`. A new case that is not added to it fails here.
    @Test func knownOpsAreExactlyTheCases() {
        #expect(AgentOp.known == Set(AgentOp.Case.allCases.map(\.rawValue)))
    }

    @Test func pingResultIsTheVersionObject() throws {
        #expect(AgentOp.pingResult == .object(["version": .number(Double(AgentProtocol.version))]))
        #expect(AgentOp.isPingResult(AgentOp.pingResult))
        #expect(!AgentOp.isPingResult(.string("pong")))
        #expect(!AgentOp.isPingResult(.object(["version": .number(Double(AgentProtocol.version) + 1)])))
        #expect(!AgentOp.isPingResult(.object([
            "version": .number(Double(AgentProtocol.version)),
            "ok": .bool(true),
        ])))
        let data = try AgentJSONCoding.encode(AgentOp.pingResult)
        #expect(String(decoding: data, as: UTF8.self) == #"{"version":\#(AgentProtocol.version)}"#)
        #expect(AgentOp.isPingResult(try AgentJSONCoding.decode(AgentJSON.self, from: data)))
    }

    @Test func everyErrorCodeStringRoundTripsAndMapsToItsExit() throws {
        let exits: [String: Int32] = [
            "app_not_running": 2,
            "disabled": 4,
            "denied": 5,
            "timeout": 6,
            "not_found": 7,
            "bad_request": 8,
            "rate_limited": 9,
            "unverified_peer": 11,
            "channel_unavailable": 12,
            "protocol_error": 13,
            "internal_error": 14,
            "forbidden": 15,
            "socket_path_too_long": 16,
            "policy_denied": 30,
            "missing_permission": 30,
            "not_configured": 31,
            "no_authorizer": 32,
            "no_biometry": 33,
            "upstream_error": 34,
            "permissions_required": 35,
            "app_not_installed": 7,
            "delivery_failed": 36,
            "gate_unreachable": 37,
        ]
        #expect(Set(AgentErrorCode.allCases.map(\.rawValue)) == Set(exits.keys))
        let unused: Set<Int32> = [3, 10, 17, 18, 19, 20, 21, 22, 23]
        #expect(unused.isDisjoint(with: Set(exits.values)))
        for code in AgentErrorCode.allCases {
            #expect(AgentErrorCode(rawValue: code.rawValue) == code)
            let encoded = try AgentJSONCoding.encode(code)
            #expect(try AgentJSONCoding.decode(AgentErrorCode.self, from: encoded) == code)
            #expect(GateExit.status(forCode: code.rawValue) == exits[code.rawValue])
            #expect(AgentWireError(code: code, message: "m").knownCode == code)
        }
        #expect(GateExit.status(forCode: "from_a_newer_app") == GateExit.failure)
        #expect(GateExit.success == 0)
        #expect(GateExit.failure == 1)
        #expect(GateExit.usage == 64)
        let raw = #"{"code":"from_a_newer_app","message":"t"}"#
        let decoded = try AgentJSONCoding.decode(AgentWireError.self, from: Data(raw.utf8))
        #expect(decoded.knownCode == nil)
        #expect(decoded.code == "from_a_newer_app")
    }

    @Test func userFacingMessagesDoNotMentionDatabases() {
        let samples: [AgentChannelError] = [
            .socketPathTooLong(length: 200),
            .channelUnavailable("no container"),
            .appNotRunning,
            .alreadyListening,
            .unverifiedPeer("no"),
            .timedOut,
            .endOfStream(receivedBytes: 0),
            .truncatedFrame,
            .frameTooLarge(length: 9, cap: 8),
            .emptyFrame,
            .malformedPayload("nope"),
            .system(call: "read", errno: 1),
        ]
        for error in samples {
            let text = error.message.lowercased()
            #expect(!text.contains("database"), "\(error)")
            #expect(!text.contains(".kdbx"), "\(error)")
            #expect(!text.contains(".psum"), "\(error)")
            #expect(!text.contains("agent access"), "\(error)")
            #expect(!text.contains("passsumo"), "\(error)")
        }
        #expect(AgentChannelError.appNotRunning.message.contains("open -a Gate425"))
        #expect(AgentChannelError.appNotRunning.code == .appNotRunning)
    }

    // MARK: - Identity constants

    @Test func requirementsPinTheTeamAndTheIdentifier() {
        #expect(AgentChannelIdentity.teamID == "2ZZ7AW39AW")
        #expect(AgentChannelIdentity.appGroupID == "2ZZ7AW39AW.app.gate425")
        #expect(AgentChannelIdentity.appSigningIdentifier == "app.gate425")
        #expect(AgentChannelIdentity.cliSigningIdentifier == "app.gate425.gate425")
        #expect(AgentChannelIdentity.clientRequirement.contains(#"identifier "app.gate425.gate425""#))
        #expect(AgentChannelIdentity.serverRequirement.contains(#"identifier "app.gate425""#))
        let requirements = [
            AgentChannelIdentity.clientRequirement,
            AgentChannelIdentity.serverRequirement,
        ]
        for requirement in requirements {
            #expect(requirement.hasPrefix("anchor apple generic and "))
            #expect(requirement.contains(#"certificate leaf[subject.OU] = "2ZZ7AW39AW""#))
            var compiled: SecRequirement?
            #expect(
                SecRequirementCreateWithString(requirement as CFString, SecCSFlags(), &compiled) == errSecSuccess
            )
        }
    }

    // MARK: - Helpers

    private static var farDeadline: ContinuousClock.Instant { .now.advanced(by: .seconds(60)) }

    private static func bigEndian(_ value: Int) -> [UInt8] {
        let v = UInt32(value)
        return [UInt8(v >> 24), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
    }
}

/// Bytes in from a fixed script, bytes out into a buffer.
final class ScriptedByteStream: AgentByteStream {
    private let input: [UInt8]
    private(set) var bytesRead = 0
    private(set) var written = Data()

    init(_ input: Data) { self.input = [UInt8](input) }

    func readExactly(_ count: Int, deadline: ContinuousClock.Instant) throws -> Data {
        _ = deadline
        let available = input.count - bytesRead
        guard available >= count else {
            bytesRead = input.count
            throw AgentChannelError.endOfStream(receivedBytes: available)
        }
        defer { bytesRead += count }
        return Data(input[bytesRead..<bytesRead + count])
    }

    func writeAll(_ data: Data, deadline: ContinuousClock.Instant) throws {
        _ = deadline
        written.append(data)
    }

    func close() {}
}
