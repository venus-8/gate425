#if !GATE425_STORE
import Foundation

/// Keccak-256 (rate 136, domain pad 0x01). Not SHA3-256 (pad 0x06).
enum Keccak256 {
    static let rate = 136
    static let outputLength = 32

    static func hash(_ data: Data) -> Data {
        hash(Array(data))
    }

    static func hash(_ bytes: [UInt8]) -> Data {
        var state = [UInt64](repeating: 0, count: 25)
        var offset = 0
        let input = bytes
        while offset + rate <= input.count {
            absorb(&state, input[offset..<(offset + rate)])
            keccakF(&state)
            offset += rate
        }
        var block = [UInt8](repeating: 0, count: rate)
        let remaining = input.count - offset
        if remaining > 0 {
            block.replaceSubrange(0..<remaining, with: input[offset..<input.count])
        }
        block[remaining] ^= 0x01
        block[rate - 1] ^= 0x80
        absorb(&state, block[0..<rate])
        keccakF(&state)
        var out = [UInt8](repeating: 0, count: outputLength)
        for i in 0..<outputLength {
            out[i] = UInt8((state[i / 8] >> (8 * (i % 8))) & 0xFF)
        }
        return Data(out)
    }

    private static func absorb(_ state: inout [UInt64], _ chunk: ArraySlice<UInt8>) {
        let bytes = Array(chunk)
        for i in 0..<(rate / 8) {
            var lane: UInt64 = 0
            for b in 0..<8 {
                lane |= UInt64(bytes[i * 8 + b]) << (8 * b)
            }
            state[i] ^= lane
        }
    }

    private static func keccakF(_ state: inout [UInt64]) {
        let rotc: [Int] = [
            1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
            27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
        ]
        let piln: [Int] = [
            10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
            15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
        ]
        let roundConstants: [UInt64] = [
            0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
            0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
            0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
            0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
            0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
            0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
        ]
        for round in 0..<24 {
            var bc = [UInt64](repeating: 0, count: 5)
            for i in 0..<5 {
                bc[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20]
            }
            for i in 0..<5 {
                let t = bc[(i + 4) % 5] ^ rotateLeft(bc[(i + 1) % 5], by: 1)
                for j in stride(from: 0, to: 25, by: 5) {
                    state[j + i] ^= t
                }
            }
            var t = state[1]
            for i in 0..<24 {
                let j = piln[i]
                bc[0] = state[j]
                state[j] = rotateLeft(t, by: rotc[i])
                t = bc[0]
            }
            for j in stride(from: 0, to: 25, by: 5) {
                for i in 0..<5 {
                    bc[i] = state[j + i]
                }
                for i in 0..<5 {
                    state[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5]
                }
            }
            state[0] ^= roundConstants[round]
        }
    }

    private static func rotateLeft(_ value: UInt64, by bits: Int) -> UInt64 {
        (value << bits) | (value >> (64 - bits))
    }
}
#endif
