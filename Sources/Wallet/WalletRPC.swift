#if !GATE425_STORE
import Darwin
import Foundation

/// JSON-RPC eth_* over HTTP. Injected so tests never touch the network.
protocol WalletHTTPClient: Sendable {
    func postJSON(url: URL, body: Data) async throws -> Data
}

/// Refuses HTTP redirects. `URLSession.shared` cannot set that per request.
final class WalletRPCSession: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    /// Session retains this delegate; keep the session for the process lifetime.
    static let shared: URLSession = {
        let delegate = WalletRPCSession()
        return URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
    }()

    private override init() {
        super.init()
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

struct URLSessionWalletHTTPClient: WalletHTTPClient {
    func postJSON(url: URL, body: Data) async throws -> Data {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = body
        let (data, response) = try await WalletRPCSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw WalletProviderError.rpcFailed("RPC HTTP request failed")
        }
        return data
    }
}

struct WalletRPCClient: Sendable {
    let http: any WalletHTTPClient
    let url: URL

    private static let rpcErrorMessage = "RPC request failed"
    private static let invalidTxHashMessage = "eth_sendRawTransaction returned an invalid hash"

    init(url: URL, http: any WalletHTTPClient) {
        self.url = url
        self.http = http
    }

    /// `^0x[0-9a-fA-F]{64}$` without a static Regex (Regex is not Sendable).
    static func isTransactionHash(_ value: String) -> Bool {
        guard value.count == 66, value.hasPrefix("0x") || value.hasPrefix("0X") else { return false }
        return value.dropFirst(2).unicodeScalars.allSatisfy { scalar in
            let v = scalar.value
            return (v >= 0x30 && v <= 0x39) || (v >= 0x41 && v <= 0x46) || (v >= 0x61 && v <= 0x66)
        }
    }

    static func validatedURL(_ raw: String) throws -> URL {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = url.host, !host.isEmpty
        else {
            throw WalletProviderError.invalidRPCURL
        }
        if isForbiddenHost(host) {
            throw WalletProviderError.invalidRPCURL
        }
        return url
    }

    /// Loopback, link-local, private, ULA, localhost, IPv4-mapped, decimal-only hosts.
    static func isForbiddenHost(_ host: String) -> Bool {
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
            // fe80::/10
            if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80 { return true }
            // fc00::/7
            if (bytes[0] & 0xfe) == 0xfc { return true }
            // ::ffff:0:0/96 — last four bytes are the embedded IPv4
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

    /// 0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16.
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

    func chainId() async throws -> UInt64 {
        let hex = try await callString(method: "eth_chainId", params: [])
        return try parseHexUInt64(hex)
    }

    func transactionCount(address: String) async throws -> UInt64 {
        let hex = try await callString(
            method: "eth_getTransactionCount",
            params: [.string(address), .string("pending")]
        )
        return try parseHexUInt64(hex)
    }

    func baseFeePerGas() async throws -> UInt64 {
        let result = try await call(method: "eth_getBlockByNumber", params: [
            .string("latest"),
            .bool(false),
        ])
        guard case .object(let block) = result,
              case .string(let hex)? = block["baseFeePerGas"]
        else {
            throw WalletProviderError.rpcNotEIP1559
        }
        return try parseHexUInt64(hex)
    }

    /// Missing method → 1 gwei tip.
    func maxPriorityFeePerGas() async throws -> UInt64 {
        do {
            let hex = try await callString(method: "eth_maxPriorityFeePerGas", params: [])
            return try parseHexUInt64(hex)
        } catch {
            return 1_000_000_000
        }
    }

    func sendRawTransaction(_ rawHex: String) async throws -> String {
        let value = try await callString(method: "eth_sendRawTransaction", params: [.string(rawHex)])
        guard Self.isTransactionHash(value) else {
            throw WalletProviderError.rpcFailed(Self.invalidTxHashMessage)
        }
        return value
    }

    private func callString(method: String, params: [AgentJSON]) async throws -> String {
        let result = try await call(method: method, params: params)
        guard case .string(let value) = result else {
            throw WalletProviderError.rpcFailed("\(method) returned a non-string result")
        }
        return value
    }

    private func call(method: String, params: [AgentJSON]) async throws -> AgentJSON {
        let request: AgentJSON = .object([
            "jsonrpc": .string("2.0"),
            "id": .number(1),
            "method": .string(method),
            "params": .array(params),
        ])
        let body = try AgentJSONCoding.encode(request)
        let data = try await http.postJSON(url: url, body: body)
        let decoded = try AgentJSONCoding.decode(AgentJSON.self, from: data)
        guard case .object(let object) = decoded else {
            throw WalletProviderError.rpcFailed("RPC response is not an object")
        }
        if case .object(let err)? = object["error"] {
            // Fixed string: never forward error.message to the agent.
            _ = err
            throw WalletProviderError.rpcFailed(Self.rpcErrorMessage)
        }
        guard let result = object["result"], result != AgentJSON.null else {
            throw WalletProviderError.rpcFailed("\(method) returned null")
        }
        return result
    }

    private func parseHexUInt64(_ hex: String) throws -> UInt64 {
        var s = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("0x") || s.hasPrefix("0X") {
            s = String(s.dropFirst(2))
        }
        guard !s.isEmpty, let value = UInt64(s, radix: 16) else {
            throw WalletProviderError.rpcFailed("invalid hex quantity")
        }
        return value
    }
}
#endif
