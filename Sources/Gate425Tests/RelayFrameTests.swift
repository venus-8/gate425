import Foundation
import Testing
@testable import Gate425

/// Relay call/reply framing helpers.
struct RelayFrameTests {
    @Test func relayCallRoundTrip() throws {
        let identity = RelayWireIdentity(
            key: "agentCLI:/opt/claude",
            kind: "agentCLI",
            displayName: "Claude Code",
            detail: "/opt/claude",
            pid: 42
        )
        let args = try JSONEncoder().encode(["owner": "acme"] as [String: String])
        let envelope = try #require(ApprovalRelayWire.relayCall(
            callID: "c1",
            op: "github_token",
            args: args,
            identity: identity,
            reason: "why"
        ))
        #expect(envelope.type == .relayCall)
        #expect(envelope.callID == "c1")
        #expect(envelope.relayOp == "github_token")
        #expect(envelope.relayReason == "why")
        #expect(ApprovalRelayWire.identity(from: envelope) == identity)

        let frame = try ApprovalRelayWire.encode(envelope)
        var decoder = ApprovalFraming.Decoder()
        let received = try decoder.append(frame)
        #expect(received.count == 1)
        #expect(received[0].callID == "c1")
        #expect(received[0].relayReason == "why")
        #expect(ApprovalRelayWire.identity(from: received[0]) == identity)
    }

    @Test func relayReplyRoundTripSuccessAndError() throws {
        let result = Data(#"{"token":"x"}"#.utf8)
        let ok = try #require(ApprovalRelayWire.relayReply(callID: "c2", result: result))
        #expect(ok.type == .relayReply)
        #expect(ok.relayResult == result)
        #expect(ok.relayError == nil)

        let err = try #require(ApprovalRelayWire.relayReply(
            callID: "c3", errorCode: "denied", message: "No."
        ))
        #expect(err.relayResult == nil)
        let decoded = try JSONDecoder().decode([String: String].self, from: try #require(err.relayError))
        #expect(decoded["code"] == "denied")
        #expect(decoded["message"] == "No.")
    }

    @Test func oversizedRelayCallReturnsNil() {
        let identity = RelayWireIdentity(key: "k", kind: "unattributed", displayName: "x", detail: nil, pid: nil)
        let huge = Data(repeating: 0x41, count: ApprovalFraming.maximumFrameLength)
        #expect(ApprovalRelayWire.relayCall(
            callID: "big",
            op: "catalog",
            args: huge,
            identity: identity
        ) == nil)
    }

    @Test func encodeThrowsFrameTooLarge() throws {
        var envelope = ApprovalEnvelope(type: .relayReply)
        envelope.callID = "x"
        envelope.relayResult = Data(repeating: 0x42, count: ApprovalFraming.maximumFrameLength)
        #expect(throws: ApprovalFraming.FramingError.frameTooLarge) {
            try ApprovalRelayWire.encode(envelope)
        }
    }

    @Test func opsAndRoleConstants() {
        #expect(ApprovalRelayWire.role == "relay")
        #expect(ApprovalRelayWire.ops == [
            "catalog", "status", "github_token", "infisical_token", "infisical_secrets",
            "kubernetes_token", "aws_credential", "wallet_address", "wallet_send", "kv_env",
            "repositories", "host_status",
        ])
        #expect(ApprovalPairing.relayServiceType == "_gate425-relay._tcp")
        #expect(ApprovalPairing.relayPairingServiceType == "_gate425-pair._tcp")
        #expect(ApprovalPairing.maximumPairedRelays == 5)
    }

    @Test func maximumKVKeysFitRelay() throws {
        let keys = (0..<100).map { String(repeating: "K", count: 126) + String(format: "%02d", $0) }
        let args = ValidatedKVEnvArguments(selector: .source("fixture"), keys: keys).wireArgs
        #expect(try ValidatedKVEnvArguments.parse(args).keys == keys)
        let data = try JSONEncoder().encode(args)
        #expect(data.count < AgentFrame.requestCap)
        let call = ApprovalRelayWire.relayCall(
            callID: "kv", op: "kv_env", args: data,
            identity: RelayWireIdentity(key: "k", kind: "agentCLI", displayName: "test"),
            limit: .relayCall
        )
        #expect(call != nil)
        let frame = try ApprovalFraming.encode(#require(call), limit: .relayCall)
        var decoder = ApprovalFraming.Decoder()
        let attach = try ApprovalFraming.encode(ApprovalEnvelope(type: .attach))
        #expect(try decoder.pop(attach + frame)?.type == .attach)
        #expect(try decoder.pop(limit: .relayCall)?.relayArgs == data)
        var unauthenticated = ApprovalFraming.Decoder()
        #expect(throws: ApprovalFraming.FramingError.frameTooLarge) {
            try unauthenticated.append(frame.prefix(4))
        }
    }

    @Test func largeKVReplyFitsRelay() throws {
        let reply = KVEnvReply(
            sourceName: "fixture", uid: "kv_test",
            secrets: ["KEY": String(repeating: "x", count: 13 * 1024)], missing: []
        )
        let data = try JSONEncoder().encode(reply.json)
        #expect(data.count < AgentFrame.responseCap)
        let envelope = ApprovalRelayWire.relayReply(callID: "kv", result: data, limit: .relayReply)
        #expect(envelope != nil)
        let frame = try ApprovalFraming.encode(#require(envelope), limit: .relayReply)
        var decoder = ApprovalFraming.Decoder()
        #expect(try decoder.pop(frame, limit: .relayReply)?.relayResult == data)
    }

    @Test func fullAgentPayloadsFitEvenWithSlashHeavyBase64() throws {
        let request = Data(repeating: 0xff, count: AgentFrame.requestCap)
        let reply = Data(repeating: 0xff, count: AgentFrame.responseCap)
        let identity = RelayWireIdentity(key: "k", kind: "agentCLI", displayName: "test")
        let call = try #require(ApprovalRelayWire.relayCall(
            callID: "c", op: "kv_env", args: request, identity: identity, limit: .relayCall
        ))
        let response = try #require(ApprovalRelayWire.relayReply(callID: "c", result: reply, limit: .relayReply))
        var decoder = ApprovalFraming.Decoder()
        let requestFrame = try ApprovalFraming.encode(call, limit: .relayCall)
        #expect(try decoder.pop(requestFrame, limit: .relayCall)?.relayArgs == request)
        let frame = try ApprovalFraming.encode(response, limit: .relayReply)
        #expect(try decoder.pop(frame.prefix(1024), limit: .relayReply) == nil)
        #expect(try decoder.pop(frame.dropFirst(1024), limit: .relayReply)?.relayResult == reply)
        #expect(throws: ApprovalFraming.FramingError.frameTooLarge) {
            try decoder.pop(frame.prefix(4), limit: .relayCall)
        }
        var wrongDirection = ApprovalFraming.Decoder()
        #expect(throws: ApprovalFraming.FramingError.frameTooLarge) {
            try wrongDirection.pop(requestFrame, limit: .relayReply)
        }
    }
}
