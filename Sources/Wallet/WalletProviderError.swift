import Foundation

enum WalletProviderError: Error, Equatable, Sendable {
    case malformedResponse(String)
    case malformedKey(String)
    case signingFailed(String)
    case grantEnded
    case rpcNotEIP1559
    case rpcFailed(String)
    case invalidAddress
    case invalidValue
    case invalidRPCURL

    var wireCode: AgentErrorCode {
        switch self {
        case .malformedResponse, .malformedKey, .signingFailed, .grantEnded, .rpcFailed:
            return .internalError
        case .rpcNotEIP1559, .invalidAddress, .invalidValue, .invalidRPCURL:
            return .badRequest
        }
    }

    var wireMessage: String {
        switch self {
        case .malformedResponse(let detail), .malformedKey(let detail), .signingFailed(let detail),
             .rpcFailed(let detail):
            return detail
        case .grantEnded:
            return "Wallet grant has ended."
        case .rpcNotEIP1559:
            return "rpc is not EIP-1559"
        case .invalidAddress:
            return "to must be 0x and 40 hex characters."
        case .invalidValue:
            return "value_wei must be a decimal string."
        case .invalidRPCURL:
            return "rpc_url must be http or https."
        }
    }
}
