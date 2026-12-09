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
}
