import Foundation

/// A heap buffer the vault owns and zeroes with `memset_s` on `wipe()` and on `deinit`.
///
/// Holds key material between the PEM file and the keychain/`SecKey` (PEM text, PKCS#8 DER,
/// PKCS#1 DER). A class over a raw allocation, not `Data`/`[UInt8]`: those are copy-on-write and
/// the standard library may reallocate them, leaving copies nobody can zero. Same shape as
/// the phone layer's `SecureBytes`, plus an explicit `wipe()` so a buffer is zero at a known point (the
/// end of an import), not whenever the last reference happens to go.
///
/// Limits, not controllable from Swift: pages can be swapped (encrypted swap), and every copy an
/// API makes outside this buffer (the `CFData` `SecItemCopyMatching` returns, `securityd`'s
/// copy, the `SecKey`'s internal key structure) is outside its reach. Hygiene that shortens the
/// life of key bytes in this process; not a defence against a reader of this process's memory.
///
/// `@unchecked Sendable`: one owner at a time. The bytes are written during creation (and by
/// `PrivateKeyPEM`'s decoder before it hands the buffer on); later access is read-only until
/// `wipe()`.
final class SecretBytes: @unchecked Sendable {
    private let buffer: UnsafeMutableRawBufferPointer
    let count: Int

    /// `count` zero bytes.
    init(count: Int) {
        precondition(count >= 0)
        self.count = count
        // `allocate` rejects zero; one spare byte keeps the empty case simple.
        buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: max(count, 1), alignment: 1)
        buffer.initializeMemory(as: UInt8.self, repeating: 0)
    }

    convenience init(copying source: UnsafeRawBufferPointer) {
        self.init(count: source.count)
        if let base = source.baseAddress, source.count > 0 {
            buffer.baseAddress!.copyMemory(from: base, byteCount: source.count)
        }
    }

    /// Copies `data` into a new buffer and zeroes `data` in place. For the one hop where an API
    /// hands over a `Data` (reading the PEM file). Zeroes THIS `Data`'s storage only: when
    /// another value shares it copy-on-write, the mutation zeroes a fresh copy and the other
    /// holder's bytes stay, so the caller must not keep other copies.
    static func consuming(_ data: inout Data) -> SecretBytes {
        let secret = data.withUnsafeBytes { SecretBytes(copying: $0) }
        wipe(&data)
        return secret
    }

    deinit {
        wipe()
        buffer.deallocate()
    }

    /// Zeroes the whole allocation. `memset_s`, not `memset`: C11 forbids eliding it as a dead
    /// store, which is what defeats a plain loop or `memset` on a buffer never read again.
    func wipe() {
        guard let base = buffer.baseAddress else { return }
        _ = memset_s(base, buffer.count, 0, buffer.count)
    }

    /// Read access; the pointer is valid only inside `body`. Copying it out recreates the
    /// uncontrolled copy this type exists to avoid.
    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try body(UnsafeRawBufferPointer(start: buffer.baseAddress, count: count))
    }

    /// Write access for the code that fills a buffer it just created (the base64 decoder).
    func withUnsafeMutableBytes<R>(_ body: (UnsafeMutableRawBufferPointer) throws -> R) rethrows -> R {
        try body(UnsafeMutableRawBufferPointer(start: buffer.baseAddress, count: count))
    }

    /// `true` when every byte is zero. Lets tests observe `wipe()`.
    var isZeroed: Bool {
        withUnsafeBytes { raw in raw.allSatisfy { $0 == 0 } }
    }

    /// Byte equality. Not constant-time: it compares two buffers the vault produced itself
    /// (stored vs read-back DER), never a secret against attacker input.
    func hasSameBytes(as other: SecretBytes) -> Bool {
        guard count == other.count else { return false }
        guard count > 0 else { return true }
        return withUnsafeBytes { lhs in
            other.withUnsafeBytes { rhs in memcmp(lhs.baseAddress!, rhs.baseAddress!, count) == 0 }
        }
    }

    /// Zeroes a `Data` in place (see `consuming` for the copy-on-write limit).
    static func wipe(_ data: inout Data) {
        guard !data.isEmpty else { return }
        data.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            _ = memset_s(base, raw.count, 0, raw.count)
        }
    }

    /// Zeroes a `CFMutableData` this module created to hand bytes to a Security API that wants
    /// a `CFData` (`SecItemAdd`, `SecKeyCreateWithData`).
    static func wipe(_ data: CFMutableData) {
        let length = CFDataGetLength(data)
        guard length > 0, let base = CFDataGetMutableBytePtr(data) else { return }
        _ = memset_s(base, length, 0, length)
    }

    /// A `CFMutableData` copy of these bytes for a Security call. The caller zeroes it with
    /// `wipe(_: CFMutableData)` as soon as the call returns. Created with its final capacity so
    /// `CFDataAppendBytes` does not reallocate and leave an unzeroed old block behind.
    func makeCFData() -> CFMutableData {
        let data = CFDataCreateMutable(nil, count)!
        withUnsafeBytes { raw in
            if let base = raw.baseAddress, raw.count > 0 {
                CFDataAppendBytes(data, base.assumingMemoryBound(to: UInt8.self), raw.count)
            }
        }
        return data
    }
}
