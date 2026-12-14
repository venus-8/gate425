#if !GATE425_STORE
import Foundation
import P256K

/// Native-coin EIP-1559 transfer (type 0x02). Empty data, empty access list, gas 21_000.
struct EIP1559Transaction: Sendable {
    var chainId: UInt64
    var nonce: UInt64
    var maxPriorityFeePerGas: UInt64
    var maxFeePerGas: UInt64
    /// Forced native transfer; callers cannot widen gas or attach calldata.
    let gasLimit: UInt64
    var to: Data
    var value: Data
    let data: Data
    let accessList: [RLPItem]

    static let transferGasLimit: UInt64 = 21_000

    init(
        chainId: UInt64,
        nonce: UInt64,
        maxPriorityFeePerGas: UInt64,
        maxFeePerGas: UInt64,
        to: Data,
        valueWei: Data
    ) {
        self.chainId = chainId
        self.nonce = nonce
        self.maxPriorityFeePerGas = maxPriorityFeePerGas
        self.maxFeePerGas = maxFeePerGas
        self.gasLimit = Self.transferGasLimit
        self.to = to
        self.value = valueWei
        self.data = Data()
        self.accessList = []
    }

    /// keccak256(0x02 || rlp([chainId, nonce, tip, maxFee, gas, to, value, data, accessList])).
    func signingHash() -> Data {
        let payload = RLP.encode([
            RLP.integer(chainId),
            RLP.integer(nonce),
            RLP.integer(maxPriorityFeePerGas),
            RLP.integer(maxFeePerGas),
            RLP.integer(gasLimit),
            .bytes(to),
            RLP.integer(bigEndian: value),
            .bytes(data),
            .list(accessList),
        ])
        return Keccak256.hash([0x02] + Array(payload))
    }

    /// Sign with Recovery key over the keccak digest (not SHA-256).
    /// Always encodes gas 21_000 and empty data (native transfer).
    func sign(privateKeyBytes: Data) throws -> (raw: Data, yParity: UInt64, r: Data, s: Data) {
        let gas = Self.transferGasLimit
        let emptyData = Data()
        let emptyAccess: [RLPItem] = []
        let hashPayload = RLP.encode([
            RLP.integer(chainId),
            RLP.integer(nonce),
            RLP.integer(maxPriorityFeePerGas),
            RLP.integer(maxFeePerGas),
            RLP.integer(gas),
            .bytes(to),
            RLP.integer(bigEndian: value),
            .bytes(emptyData),
            .list(emptyAccess),
        ])
        let hash = Keccak256.hash([0x02] + Array(hashPayload))
        // Module-level HashDigest (P256K product); not nested under the P256K enum.
        let digest = try HashDigest(Array(hash))
        let recoveryKey = try P256K.Recovery.PrivateKey(dataRepresentation: privateKeyBytes)
        let signature = recoveryKey.signature(for: digest)
        let compact = signature.compactRepresentation
        let sigBytes = Data(compact.signature)
        guard sigBytes.count == 64 else {
            throw WalletProviderError.signingFailed("compact signature must be 64 bytes")
        }
        let yParity = UInt64(compact.recoveryId)
        guard yParity <= 1 else {
            throw WalletProviderError.signingFailed("yParity must be 0 or 1")
        }
        let r = sigBytes.prefix(32)
        let s = sigBytes.suffix(32)
        let signedPayload = RLP.encode([
            RLP.integer(chainId),
            RLP.integer(nonce),
            RLP.integer(maxPriorityFeePerGas),
            RLP.integer(maxFeePerGas),
            RLP.integer(gas),
            .bytes(to),
            RLP.integer(bigEndian: value),
            .bytes(emptyData),
            .list(emptyAccess),
            RLP.integer(yParity),
            RLP.integer(bigEndian: Data(r)),
            RLP.integer(bigEndian: Data(s)),
        ])
        let raw = Data([0x02]) + signedPayload
        return (raw, yParity, Data(r), Data(s))
    }

    /// Hex `0x…` of the signed raw transaction.
    static func hexPrefix(_ data: Data) -> String {
        "0x" + data.map { String(format: "%02x", $0) }.joined()
    }
}

/// Decimal wei string → big-endian bytes (no leading zeros unless zero). ASCII digits only; uint256.
enum WeiAmount {
    enum Error: Swift.Error, Equatable {
        case invalid
        case negative
    }

    static let maxBytes = 32
    /// 2^256 - 1 has 78 decimal digits; longer strings cannot fit in uint256.
    static let maxDecimalDigits = 78

    static func bytes(decimal: String) throws -> Data {
        let trimmed = decimal.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              trimmed.count <= maxDecimalDigits,
              trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x30 && $0.value <= 0x39 })
        else {
            throw Error.invalid
        }
        var digits: [Int] = []
        digits.reserveCapacity(trimmed.unicodeScalars.count)
        for scalar in trimmed.unicodeScalars {
            digits.append(Int(scalar.value - 0x30))
        }
        if digits.allSatisfy({ $0 == 0 }) {
            return Data()
        }
        var bytes = [UInt8]()
        while !(digits.count == 1 && digits[0] == 0) {
            var remainder = 0
            var next = [Int]()
            for d in digits {
                let value = remainder * 10 + d
                let q = value / 256
                remainder = value % 256
                if !next.isEmpty || q != 0 {
                    next.append(q)
                }
            }
            bytes.insert(UInt8(remainder), at: 0)
            if bytes.count > maxBytes {
                throw Error.invalid
            }
            digits = next.isEmpty ? [0] : next
        }
        guard bytes.count <= maxBytes else {
            throw Error.invalid
        }
        return Data(bytes)
    }
}
#endif
