#if !GATE425_STORE
import Foundation

/// Minimal RLP encoder for EIP-1559 transaction fields.
enum RLP {
    static func encode(_ items: [RLPItem]) -> Data {
        encodeList(items)
    }

    static func encode(_ item: RLPItem) -> Data {
        switch item {
        case .bytes(let data):
            return encodeBytes(data)
        case .list(let items):
            return encodeList(items)
        }
    }

    /// Big-endian integer with no leading zero. Zero is empty bytes.
    static func integer(_ value: UInt64) -> RLPItem {
        if value == 0 { return .bytes(Data()) }
        var bytes = [UInt8]()
        var remaining = value
        while remaining > 0 {
            bytes.insert(UInt8(remaining & 0xFF), at: 0)
            remaining >>= 8
        }
        return .bytes(Data(bytes))
    }

    /// Big-endian from an arbitrary-length unsigned integer (decimal string or raw bytes).
    static func integer(bigEndian bytes: Data) -> RLPItem {
        var trimmed = bytes
        while trimmed.first == 0 {
            trimmed.removeFirst()
        }
        return .bytes(trimmed)
    }

    private static func encodeBytes(_ data: Data) -> Data {
        if data.count == 1, data[0] < 0x80 {
            return data
        }
        if data.count <= 55 {
            return Data([0x80 + UInt8(data.count)]) + data
        }
        let length = encodeLength(data.count)
        return Data([0xB7 + UInt8(length.count)]) + length + data
    }

    private static func encodeList(_ items: [RLPItem]) -> Data {
        let payload = items.reduce(into: Data()) { $0.append(encode($1)) }
        if payload.count <= 55 {
            return Data([0xC0 + UInt8(payload.count)]) + payload
        }
        let length = encodeLength(payload.count)
        return Data([0xF7 + UInt8(length.count)]) + length + payload
    }

    private static func encodeLength(_ value: Int) -> Data {
        var remaining = value
        var bytes = [UInt8]()
        while remaining > 0 {
            bytes.insert(UInt8(remaining & 0xFF), at: 0)
            remaining >>= 8
        }
        return Data(bytes)
    }
}

enum RLPItem: Sendable {
    case bytes(Data)
    case list([RLPItem])
}
#endif
