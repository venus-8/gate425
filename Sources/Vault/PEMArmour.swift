import Foundation

/// PEM armour shared by `PrivateKeyPEM` and the kubeconfig client key.
///
/// One reader so the line split, the label, the `ENCRYPTED` header scan and the base64
/// decode cannot drift. The PEM text stays bytes: a `String` cannot be zeroed. The caller
/// owns the input. Each block's DER is a `SecretBytes` the caller wipes.
enum PEMArmour {
    enum Failure: Error {
        case notPEM
        case encrypted
    }

    struct Block {
        /// The armour label (`RSA PRIVATE KEY`, `CERTIFICATE`, …), not the body.
        let label: [UInt8]
        let der: SecretBytes
    }

    private static let beginPrefix = Array("-----BEGIN ".utf8)
    private static let endPrefix = Array("-----END ".utf8)
    private static let dashes = Array("-----".utf8)
    private static let encryptedLabel = Array("ENCRYPTED PRIVATE KEY".utf8)
    private static let encryptedMarker = Array("ENCRYPTED".utf8)

    /// Every block in order. Junk between blocks, a mismatched END, an empty body, or
    /// trailing text is `notPEM`. An encrypted label or a `Proc-Type`/`DEK-Info` header
    /// that contains `ENCRYPTED` is `encrypted`.
    static func blocks(in pem: UnsafeRawBufferPointer) throws -> [Block] {
        let lines = nonBlankLines(pem)
        guard !lines.isEmpty else { throw Failure.notPEM }
        var blocks: [Block] = []
        var index = 0
        while index < lines.count {
            guard let label = armourLabel(pem, line: lines[index], prefix: beginPrefix) else {
                throw Failure.notPEM
            }
            if pem[label].elementsEqual(encryptedLabel) { throw Failure.encrypted }
            index += 1
            var body: [Range<Int>] = []
            var closed = false
            while index < lines.count {
                if let endLabel = armourLabel(pem, line: lines[index], prefix: endPrefix) {
                    guard pem[endLabel].elementsEqual(pem[label]) else { throw Failure.notPEM }
                    index += 1
                    closed = true
                    break
                }
                if pem[lines[index]].contains(UInt8(ascii: ":")) {
                    if contains(pem[lines[index]], encryptedMarker) { throw Failure.encrypted }
                    throw Failure.notPEM
                }
                body.append(lines[index])
                index += 1
            }
            guard closed, !body.isEmpty else { throw Failure.notPEM }
            let labelBytes = Array(pem[label])
            blocks.append(Block(label: labelBytes, der: try decodeBase64(pem, lines: body)))
        }
        guard !blocks.isEmpty else { throw Failure.notPEM }
        return blocks
    }

    private static func isSpace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09 || byte == 0x0D
    }

    /// Lines split on LF, trailing spaces/tabs/CR trimmed, blank lines dropped.
    private static func nonBlankLines(_ pem: UnsafeRawBufferPointer) -> [Range<Int>] {
        var lines: [Range<Int>] = []
        var start = 0
        func close(_ end: Int) {
            var lower = start
            var upper = end
            while lower < upper, isSpace(pem[lower]) { lower += 1 }
            while upper > lower, isSpace(pem[upper - 1]) { upper -= 1 }
            if lower < upper { lines.append(lower..<upper) }
        }
        for index in 0..<pem.count where pem[index] == 0x0A {
            close(index)
            start = index + 1
        }
        close(pem.count)
        return lines
    }

    private static func armourLabel(
        _ pem: UnsafeRawBufferPointer,
        line: Range<Int>,
        prefix: [UInt8]
    ) -> Range<Int>? {
        guard line.count > prefix.count + dashes.count else { return nil }
        let labelStart = line.lowerBound + prefix.count
        let labelEnd = line.upperBound - dashes.count
        guard pem[line.lowerBound..<labelStart].elementsEqual(prefix),
              pem[labelEnd..<line.upperBound].elementsEqual(dashes)
        else { return nil }
        return labelStart..<labelEnd
    }

    private static func contains(_ haystack: Slice<UnsafeRawBufferPointer>, _ needle: [UInt8]) -> Bool {
        guard haystack.count >= needle.count else { return false }
        var index = haystack.startIndex
        while index + needle.count <= haystack.endIndex {
            if haystack[index..<(index + needle.count)].elementsEqual(needle) { return true }
            index += 1
        }
        return false
    }

    private static func sextet(_ byte: UInt8) -> UInt32? {
        switch byte {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"): UInt32(byte - UInt8(ascii: "A"))
        case UInt8(ascii: "a")...UInt8(ascii: "z"): UInt32(byte - UInt8(ascii: "a")) + 26
        case UInt8(ascii: "0")...UInt8(ascii: "9"): UInt32(byte - UInt8(ascii: "0")) + 52
        case UInt8(ascii: "+"): 62
        case UInt8(ascii: "/"): 63
        default: nil
        }
    }

    /// Standard-alphabet base64 straight into a `SecretBytes`. Padding only at the very end.
    private static func decodeBase64(_ pem: UnsafeRawBufferPointer, lines: [Range<Int>]) throws -> SecretBytes {
        let characters = lines.reduce(0) { $0 + $1.count }
        let scratch = SecretBytes(count: characters / 4 * 3 + 3)
        defer { scratch.wipe() }
        var accumulator: UInt32 = 0
        var quantum = 0
        var padding = 0
        var written = 0
        var finished = false
        try scratch.withUnsafeMutableBytes { out in
            for line in lines {
                for index in line {
                    guard !finished else { throw Failure.notPEM }
                    let byte = pem[index]
                    if byte == UInt8(ascii: "=") {
                        guard quantum >= 2 else { throw Failure.notPEM }
                        padding += 1
                        accumulator <<= 6
                    } else {
                        guard padding == 0, let value = sextet(byte) else { throw Failure.notPEM }
                        accumulator = (accumulator << 6) | value
                    }
                    quantum += 1
                    if quantum == 4 {
                        let produced = 3 - padding
                        out[written] = UInt8(truncatingIfNeeded: accumulator >> 16)
                        if produced > 1 { out[written + 1] = UInt8(truncatingIfNeeded: accumulator >> 8) }
                        if produced > 2 { out[written + 2] = UInt8(truncatingIfNeeded: accumulator) }
                        written += produced
                        quantum = 0
                        accumulator = 0
                        if padding > 0 { finished = true }
                    }
                }
            }
        }
        accumulator = 0
        guard quantum == 0, written > 0 else { throw Failure.notPEM }
        return scratch.withUnsafeBytes { SecretBytes(copying: UnsafeRawBufferPointer(rebasing: $0[0..<written])) }
    }
}
