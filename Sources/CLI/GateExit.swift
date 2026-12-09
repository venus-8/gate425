import Foundation

/// Process status for one channel error. Stable: scripts key on the number, so a code is never
/// renumbered. Usage is 64 (`EX_USAGE`); an error string this build does not know is 1.
///
/// Numbers left unused, from codes that were not ported: 3 (`db_not_open`), 10 (`locked`),
/// 17 (`phone_not_delivered`), 18 (`write_not_granted`), 19 (`read_only`), 20
/// (`ssh_agent_disabled`), 22 (`ssh_socket_unavailable`), 23 (`ssh_no_marked_keys`). 21 was
/// already unused.
enum GateExit {
    static let success: Int32 = 0
    static let failure: Int32 = 1
    static let usage: Int32 = 64

    static func status(forCode code: String) -> Int32 {
        guard let known = AgentErrorCode(rawValue: code) else { return failure }
        switch known {
        case .appNotRunning: return 2
        case .disabled: return 4
        case .denied: return 5
        case .timeout: return 6
        case .notFound: return 7
        case .badRequest: return 8
        case .rateLimited: return 9
        case .unverifiedPeer: return 11
        case .channelUnavailable: return 12
        case .protocolError: return 13
        case .internalError: return 14
        case .forbidden: return 15
        case .socketPathTooLong: return 16
        case .policyDenied: return 30
        // Refines policy_denied: same exit so scripts that key on 30 still catch it.
        case .missingPermission: return 30
        case .notConfigured: return 31
        case .noAuthorizer: return 32
        case .noBiometry: return 33
        case .upstreamError: return 34
        case .permissionsRequired: return 35
        // Refines the former not_found mapping for notInstalled; same exit as not_found.
        case .appNotInstalled: return 7
        // MCP file delivery only; CLI github-token stays inline.
        case .deliveryFailed: return 36
        // Relay mode: paired gate asleep or off the network.
        case .gateUnreachable: return 37
        }
    }
}
