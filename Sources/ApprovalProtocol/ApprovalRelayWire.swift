import Foundation

/// Wire constants and helpers for remote-gate relay frames. Lives in ApprovalProtocol so
/// framing tests need no AgentChannel types; the Relay layer maps identity/args to agent ops.
///
/// Invariant: the gate never keys, audits or shows a host name from a relay-sent field. GrantKey
/// and audit use the paired `relayID` (and the paired display name) from `paired-relays`.
enum ApprovalRelayWire {
    static let role = "relay"
    /// `host_status` is relay-session only: all live grants for the paired relayID, no
    /// tokens. Not an agent-channel / MCP op.
    static let ops: Set<String> = [
        "catalog", "status", "github_token", "infisical_token", "infisical_secrets",
        "kubernetes_token", "aws_credential", "wallet_address", "wallet_send", "kv_env", "repositories",
        "host_status",
    ]

    /// Builds a `relayCall` envelope. `nil` when the encoded frame would exceed
    /// ``ApprovalFraming/maximumFrameLength``. There is no `host` field: the gate takes the host
    /// token from its own pairing record.
    static func relayCall(
        callID: String,
        op: String,
        args: Data?,
        identity: RelayWireIdentity,
        reason: String? = nil
    ) -> ApprovalEnvelope? {
        guard let identityData = try? JSONEncoder().encode(identity) else { return nil }
        var envelope = ApprovalEnvelope(type: .relayCall)
        envelope.callID = callID
        envelope.relayOp = op
        envelope.relayArgs = args
        envelope.relayIdentity = identityData
        envelope.relayReason = reason
        return Self.framed(envelope)
    }

    /// Builds a successful `relayReply`. `nil` when oversized.
    static func relayReply(callID: String, result: Data) -> ApprovalEnvelope? {
        var envelope = ApprovalEnvelope(type: .relayReply)
        envelope.callID = callID
        envelope.relayResult = result
        return Self.framed(envelope)
    }

    /// Builds a failed `relayReply` with `{code,message}` JSON. `nil` when oversized.
    static func relayReply(callID: String, errorCode: String, message: String) -> ApprovalEnvelope? {
        struct WireError: Codable {
            let code: String
            let message: String
        }
        guard let errorData = try? JSONEncoder().encode(WireError(code: errorCode, message: message)) else {
            return nil
        }
        var envelope = ApprovalEnvelope(type: .relayReply)
        envelope.callID = callID
        envelope.relayError = errorData
        return Self.framed(envelope)
    }

    /// Decodes ``RelayWireIdentity`` from a `relayCall`.
    static func identity(from envelope: ApprovalEnvelope) -> RelayWireIdentity? {
        guard let data = envelope.relayIdentity else { return nil }
        return try? JSONDecoder().decode(RelayWireIdentity.self, from: data)
    }

    /// Encodes then checks the body against the frame cap without trapping.
    static func framed(_ envelope: ApprovalEnvelope) -> ApprovalEnvelope? {
        guard let body = try? JSONEncoder().encode(envelope),
              body.count <= ApprovalFraming.maximumFrameLength
        else { return nil }
        return envelope
    }

    /// Encodes `envelope` for the wire, or throws ``ApprovalFraming/FramingError/frameTooLarge``.
    static func encode(_ envelope: ApprovalEnvelope) throws -> Data {
        let body = try JSONEncoder().encode(envelope)
        guard body.count <= ApprovalFraming.maximumFrameLength else {
            throw ApprovalFraming.FramingError.frameTooLarge
        }
        var length = UInt32(body.count).bigEndian
        var frame = withUnsafeBytes(of: &length) { Data($0) }
        frame.append(body)
        return frame
    }
}

/// Caller identity as JSON on a `relayCall`. Mirrors `AgentClientIdentity` fields without
/// importing AgentChannel into ApprovalProtocol.
struct RelayWireIdentity: Codable, Equatable, Sendable {
    var key: String
    /// `application` | `executable` | `agentCLI` | `interpreter` | `terminal` | `unattributed`
    var kind: String
    var displayName: String
    var detail: String?
    var pid: Int32?
}
