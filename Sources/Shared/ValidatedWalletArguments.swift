import Darwin
import Foundation

/// Validated args for `wallet_address`: optional wallet, account_index, ttl_hours; reason is top-level.
struct ValidatedWalletAddressArguments: Sendable, Equatable {
    let wallet: String?
    let accountIndex: Int
    let ttlHours: Int?

    static let knownKeys: Set<String> = ["wallet", "account_index", "ttl_hours"]
    static let maxWalletCharacters = 512
    static let maxTTLHours = 24 * 365
    static let maxAccountIndex = 20

    static func parse(_ args: [String: AgentJSON]?) throws(AgentCallError) -> ValidatedWalletAddressArguments {
        let args = args ?? [:]
        if args.keys.contains(where: { !knownKeys.contains($0) }) {
            throw Self.badRequest(
                "Unknown argument; wallet_address takes wallet, account_index, ttl_hours."
            )
        }
        return ValidatedWalletAddressArguments(
            wallet: try parseWallet(args["wallet"]),
            accountIndex: try parseAccountIndex(args["account_index"]),
            ttlHours: try parseTTL(args["ttl_hours"])
        )
    }

    var wireArgs: [String: AgentJSON] {
        var object: [String: AgentJSON] = [
            "account_index": .number(Double(accountIndex)),
        ]
        if let wallet { object["wallet"] = .string(wallet) }
        if let ttlHours { object["ttl_hours"] = .number(Double(ttlHours)) }
        return object
    }

    private static func parseWallet(_ value: AgentJSON?) throws(AgentCallError) -> String? {
        switch value {
        case nil, .null?:
            return nil
        case .string(let raw)?:
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { return nil }
            guard trimmed.count <= maxWalletCharacters,
                  trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F })
            else {
                throw Self.badRequest("wallet must be a catalog alias or id; call catalog.")
            }
            return trimmed
        default:
            throw Self.badRequest("wallet must be a catalog alias or id; call catalog.")
        }
    }

    private static func parseAccountIndex(_ value: AgentJSON?) throws(AgentCallError) -> Int {
        switch value {
        case nil, .null?:
            return 0
        case .number(let n)? where n.isFinite && n.rounded() == n
            && n >= 0 && n <= Double(maxAccountIndex):
            return Int(n)
        default:
            throw Self.badRequest("account_index must be a whole number from 0 to 20.")
        }
    }

    private static func parseTTL(_ value: AgentJSON?) throws(AgentCallError) -> Int? {
        switch value {
        case nil, .null?:
            return nil
        case .number(let hours)? where hours.isFinite && hours.rounded() == hours
            && hours >= 1 && hours <= Double(maxTTLHours):
            return Int(hours)
        default:
            throw Self.badRequest("ttl_hours must be a whole number of hours, at least 1.")
        }
    }

    private static func badRequest(_ message: String) -> AgentCallError {
        AgentCallError(AgentWireError(code: .badRequest, message: message))
    }
}

/// Validated args for `wallet_send`.
struct ValidatedWalletSendArguments: Sendable, Equatable {
    let wallet: String?
    let to: String
    let valueWei: String
    let rpcURL: String
    let accountIndex: Int
    let ttlHours: Int?

    static let knownKeys: Set<String> = [
        "wallet", "to", "value_wei", "rpc_url", "account_index", "ttl_hours",
    ]
    static let maxWalletCharacters = 512
    static let maxTTLHours = 24 * 365
    static let maxAccountIndex = 20
    static let maxRPCURLCharacters = 2048

    static func parse(_ args: [String: AgentJSON]?) throws(AgentCallError) -> ValidatedWalletSendArguments {
        let args = args ?? [:]
        if args.keys.contains(where: { !knownKeys.contains($0) }) {
            throw Self.badRequest(
                "Unknown argument; wallet_send takes wallet, to, value_wei, rpc_url, account_index, ttl_hours."
            )
        }
        return ValidatedWalletSendArguments(
            wallet: try parseWallet(args["wallet"]),
            to: try parseTo(args["to"]),
            valueWei: try parseValueWei(args["value_wei"]),
            rpcURL: try parseRPCURL(args["rpc_url"]),
            accountIndex: try parseAccountIndex(args["account_index"]),
            ttlHours: try parseTTL(args["ttl_hours"])
        )
    }

    var wireArgs: [String: AgentJSON] {
        var object: [String: AgentJSON] = [
            "to": .string(to),
            "value_wei": .string(valueWei),
            "rpc_url": .string(rpcURL),
            "account_index": .number(Double(accountIndex)),
        ]
        if let wallet { object["wallet"] = .string(wallet) }
        if let ttlHours { object["ttl_hours"] = .number(Double(ttlHours)) }
        return object
    }

    private static func parseWallet(_ value: AgentJSON?) throws(AgentCallError) -> String? {
        switch value {
        case nil, .null?:
            return nil
        case .string(let raw)?:
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { return nil }
            guard trimmed.count <= maxWalletCharacters,
                  trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F })
            else {
                throw Self.badRequest("wallet must be a catalog alias or id; call catalog.")
            }
            return trimmed
        default:
            throw Self.badRequest("wallet must be a catalog alias or id; call catalog.")
        }
    }

    private static func parseTo(_ value: AgentJSON?) throws(AgentCallError) -> String {
        guard case .string(let raw)? = value else {
            throw Self.badRequest("to must be 0x and 40 hex characters.")
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count == 42,
              trimmed.lowercased().hasPrefix("0x"),
              trimmed.dropFirst(2).allSatisfy(\.isHexDigit)
        else {
            throw Self.badRequest("to must be 0x and 40 hex characters.")
        }
        return trimmed
    }

    private static func parseValueWei(_ value: AgentJSON?) throws(AgentCallError) -> String {
        guard case .string(let raw)? = value else {
            throw Self.badRequest("value_wei must be a decimal string, not a JSON number.")
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        // ASCII 0-9 only (Character.isNumber accepts other Unicode digits); uint256 ≤ 78 digits.
        guard !trimmed.isEmpty,
              trimmed.count <= 78,
              trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x30 && $0.value <= 0x39 })
        else {
            throw Self.badRequest("value_wei must be a decimal string, not a JSON number.")
        }
        return trimmed
    }

    private static func parseRPCURL(_ value: AgentJSON?) throws(AgentCallError) -> String {
        guard case .string(let raw)? = value else {
            throw Self.badRequest("rpc_url must be http or https.")
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count <= maxRPCURLCharacters,
              let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = url.host, !host.isEmpty,
              !isForbiddenRPCHost(host)
        else {
            throw Self.badRequest("rpc_url must be http or https.")
        }
        return trimmed
    }

    /// Same ranges as `WalletRPCClient.isForbiddenHost` (Shared cannot import Wallet).
    private static func isForbiddenRPCHost(_ host: String) -> Bool {
        let h = host.lowercased()
        if h == "localhost" || h.hasSuffix(".localhost") {
            return true
        }
        if !h.isEmpty, h.unicodeScalars.allSatisfy({ $0.value >= 0x30 && $0.value <= 0x39 }) {
            return true
        }
        var addr4 = in_addr()
        if h.withCString({ inet_pton(AF_INET, $0, &addr4) }) == 1 {
            let ip = UInt32(bigEndian: addr4.s_addr)
            return isForbiddenIPv4(ip)
        }
        var addr6 = in6_addr()
        if h.withCString({ inet_pton(AF_INET6, $0, &addr6) }) == 1 {
            let bytes = withUnsafeBytes(of: addr6) { Array($0) }
            if bytes.prefix(15).allSatisfy({ $0 == 0 }) && bytes[15] == 1 { return true }
            if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80 { return true }
            if (bytes[0] & 0xfe) == 0xfc { return true }
            if bytes.prefix(10).allSatisfy({ $0 == 0 })
                && bytes[10] == 0xff && bytes[11] == 0xff
            {
                let mapped = (UInt32(bytes[12]) << 24)
                    | (UInt32(bytes[13]) << 16)
                    | (UInt32(bytes[14]) << 8)
                    | UInt32(bytes[15])
                return isForbiddenIPv4(mapped)
            }
            return false
        }
        return false
    }

    private static func isForbiddenIPv4(_ ip: UInt32) -> Bool {
        let a = (ip >> 24) & 0xff
        let b = (ip >> 16) & 0xff
        if a == 0 { return true }
        if a == 10 { return true }
        if a == 127 { return true }
        if a == 169 && b == 254 { return true }
        if a == 192 && b == 168 { return true }
        if a == 172 && (16...31).contains(b) { return true }
        return false
    }

    private static func parseAccountIndex(_ value: AgentJSON?) throws(AgentCallError) -> Int {
        switch value {
        case nil, .null?:
            return 0
        case .number(let n)? where n.isFinite && n.rounded() == n
            && n >= 0 && n <= Double(maxAccountIndex):
            return Int(n)
        default:
            throw Self.badRequest("account_index must be a whole number from 0 to 20.")
        }
    }

    private static func parseTTL(_ value: AgentJSON?) throws(AgentCallError) -> Int? {
        switch value {
        case nil, .null?:
            return nil
        case .number(let hours)? where hours.isFinite && hours.rounded() == hours
            && hours >= 1 && hours <= Double(maxTTLHours):
            return Int(hours)
        default:
            throw Self.badRequest("ttl_hours must be a whole number of hours, at least 1.")
        }
    }

    private static func badRequest(_ message: String) -> AgentCallError {
        AgentCallError(AgentWireError(code: .badRequest, message: message))
    }
}

