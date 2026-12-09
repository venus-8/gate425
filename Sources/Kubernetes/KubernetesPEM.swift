import CryptoKit
import Foundation
import Security

/// Why a kubeconfig private key or certificate PEM was refused.
enum KubernetesKeyError: Error, Equatable, Sendable {
    case notPEM
    case encrypted
    case unsupported
    case malformed
}

/// PEM blocks via `PEMArmour`. RSA PKCS#1 / PKCS#8 structure is still checked by
/// `PrivateKeyPEM.validatePKCS1` and `unwrapPKCS8`. An `EC PRIVATE KEY` label is accepted
/// here; `PrivateKeyPEM` refuses it because a GitHub App key is RSA.
enum KubernetesPEM {
    static let maximumPEMBytes = 256 * 1024

    struct Block {
        let label: String
        let der: SecretBytes
    }

    static func blocks(in pem: SecretBytes) throws -> [Block] {
        try pem.withUnsafeBytes { raw in
            guard raw.count > 0, raw.count <= maximumPEMBytes else { throw KubernetesKeyError.notPEM }
            let parsed: [PEMArmour.Block]
            do {
                parsed = try PEMArmour.blocks(in: raw)
            } catch PEMArmour.Failure.encrypted {
                throw KubernetesKeyError.encrypted
            } catch {
                throw KubernetesKeyError.notPEM
            }
            return parsed.map { block in
                Block(label: String(bytes: block.label, encoding: .utf8) ?? "", der: block.der)
            }
        }
    }
}

/// A kubeconfig client key, reduced to the bytes `SecKeyCreateWithData` accepts.
///
/// RSA is PKCS#1 DER (`PrivateKeyPEM.validatePKCS1`, without the GitHub 2048-bit floor:
/// `VaultKey.minimumBits` is the App key rule, and the cluster chooses its own key —
/// ). EC is the SEC1 private scalar. PKCS#8 `PRIVATE KEY` is unwrapped
/// with `PrivateKeyPEM.unwrapPKCS8` when the algorithm is `rsaEncryption`; an EC algorithm
/// comes back as `unsupportedType` and is parsed here.
enum KubernetesPrivateKey: Sendable {
    case rsaPKCS1(SecretBytes)
    /// `point` is the uncompressed public point `04 || X || Y` (not secret).
    /// `SecKeyCreateWithData` wants ANSI X9.63 `04 || X || Y || K` for an EC private key
    /// (`SecKey.h`); the scalar alone is `errSecParam`.
    case ellipticCurve(bits: Int, scalar: SecretBytes, point: Data)

    func wipe() {
        switch self {
        case .rsaPKCS1(let bytes): bytes.wipe()
        case .ellipticCurve(_, let bytes, _): bytes.wipe()
        }
    }

    /// In-memory key. Does not touch the keychain. The caller wipes `self` when it is done;
    /// this copies into a `CFData` that is wiped before returning.
    func secKey() throws -> SecKey {
        switch self {
        case .rsaPKCS1(let der):
            let data = der.makeCFData()
            defer { SecretBytes.wipe(data) }
            return try KubernetesPrivateKey.makeKey(data, [
                kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            ])
        case .ellipticCurve(let bits, let scalar, let point):
            let copy = try KubernetesPrivateKey.x963Private(point: point, scalar: scalar, bits: bits)
            defer { copy.wipe() }
            let data = copy.makeCFData()
            defer { SecretBytes.wipe(data) }
            return try KubernetesPrivateKey.makeKey(data, [
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                kSecAttrKeySizeInBits as String: bits,
            ])
        }
    }

    /// `kSecAttrApplicationLabel` of this key's public half: the value the data-protection
    /// keychain uses to pair a private key with a certificate.
    func applicationLabel() throws -> Data {
        let privateKey = try secKey()
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else { throw KubernetesKeyError.malformed }
        return try KubernetesPrivateKey.applicationLabel(of: publicKey)
    }

    /// Bytes to store under `kSecValueData`, wiped by the caller.
    func keychainData() throws -> SecretBytes {
        switch self {
        case .rsaPKCS1(let der):
            return der.withUnsafeBytes { SecretBytes(copying: $0) }
        case .ellipticCurve(let bits, let scalar, let point):
            return try Self.x963Private(point: point, scalar: scalar, bits: bits)
        }
    }

    var keyType: CFString {
        switch self {
        case .rsaPKCS1: kSecAttrKeyTypeRSA
        case .ellipticCurve: kSecAttrKeyTypeECSECPrimeRandom
        }
    }

    var keySizeInBits: Int? {
        switch self {
        case .rsaPKCS1: nil
        case .ellipticCurve(let bits, _, _): bits
        }
    }

    private static func makeKey(_ data: CFData, _ attributes: [String: Any]) throws -> SecKey {
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(data, attributes as CFDictionary, &error) else {
            error?.release()
            throw KubernetesKeyError.malformed
        }
        return key
    }

    /// `04 || X || Y || K`. `point` already includes the `04` prefix.
    private static func x963Private(point: Data, scalar: SecretBytes, bits: Int) throws -> SecretBytes {
        let scalarBytes = try sizedScalar(scalar, bits: bits)
        defer { scalarBytes.wipe() }
        let out = SecretBytes(count: point.count + scalarBytes.count)
        point.withUnsafeBytes { source in
            out.withUnsafeMutableBytes { destination in
                guard let from = source.baseAddress, let to = destination.baseAddress else { return }
                to.copyMemory(from: from, byteCount: source.count)
            }
        }
        scalarBytes.withUnsafeBytes { source in
            out.withUnsafeMutableBytes { destination in
                guard let from = source.baseAddress, let to = destination.baseAddress else { return }
                to.advanced(by: point.count).copyMemory(from: from, byteCount: source.count)
            }
        }
        return out
    }

    /// Public point of an SEC1 key that omitted the optional BIT STRING. The scalar is the
    /// imported key; this only recovers the public half `SecKey` requires.
    fileprivate static func publicPoint(_ scalar: SecretBytes, bits: Int) throws -> Data {
        try scalar.withUnsafeBytes { raw in
            let data = Data(raw)
            switch bits {
            case 256:
                return try P256.Signing.PrivateKey(rawRepresentation: data).publicKey.x963Representation
            case 384:
                return try P384.Signing.PrivateKey(rawRepresentation: data).publicKey.x963Representation
            case 521:
                return try P521.Signing.PrivateKey(rawRepresentation: data).publicKey.x963Representation
            default:
                throw KubernetesKeyError.unsupported
            }
        }
    }

    private static func sizedScalar(_ scalar: SecretBytes, bits: Int) throws -> SecretBytes {
        let size = (bits + 7) / 8
        guard scalar.count > 0, scalar.count <= size else { throw KubernetesKeyError.malformed }
        let copy = SecretBytes(count: size)
        scalar.withUnsafeBytes { raw in
            copy.withUnsafeMutableBytes { out in
                guard let source = raw.baseAddress, let destination = out.baseAddress else { return }
                destination.advanced(by: size - raw.count).copyMemory(from: source, byteCount: raw.count)
            }
        }
        return copy
    }

    fileprivate static func applicationLabel(of key: SecKey) throws -> Data {
        guard let attrs = SecKeyCopyAttributes(key) as? [String: Any],
              let label = attrs[kSecAttrApplicationLabel as String] as? Data,
              !label.isEmpty
        else { throw KubernetesKeyError.malformed }
        return label
    }
}

enum KubernetesPrivateKeyPEM {
    /// `id-ecPublicKey` 1.2.840.10045.2.1.
    static let idECPublicKey: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
    /// `prime256v1` 1.2.840.10045.3.1.7.
    static let prime256v1: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
    /// `secp384r1` 1.3.132.0.34.
    static let secp384r1: [UInt8] = [0x2B, 0x81, 0x04, 0x00, 0x22]
    /// `secp521r1` 1.3.132.0.35.
    static let secp521r1: [UInt8] = [0x2B, 0x81, 0x04, 0x00, 0x23]

    static func parse(_ pem: SecretBytes) throws -> KubernetesPrivateKey {
        do {
            return try parseBlocks(pem)
        } catch let error as KubernetesKeyError {
            throw error
        } catch let error as VaultError {
            // DERReader throws VaultError. Callers of the importer see only KubernetesKeyError.
            throw map(error)
        } catch {
            throw KubernetesKeyError.malformed
        }
    }

    private static func parseBlocks(_ pem: SecretBytes) throws -> KubernetesPrivateKey {
        let blocks = try KubernetesPEM.blocks(in: pem)
        guard blocks.count == 1 else { throw KubernetesKeyError.unsupported }
        let block = blocks[0]
        switch block.label {
        case "RSA PRIVATE KEY":
            try acceptRSA(block.der)
            return .rsaPKCS1(block.der)
        case "EC PRIVATE KEY":
            let parsed = try parseSEC1(block.der, expectedCurve: nil)
            block.der.wipe()
            return .ellipticCurve(bits: parsed.bits, scalar: parsed.scalar, point: parsed.point)
        case "PRIVATE KEY":
            return try parsePKCS8(block)
        case "ENCRYPTED PRIVATE KEY":
            throw KubernetesKeyError.encrypted
        default:
            throw KubernetesKeyError.unsupported
        }
    }

    /// Structure via `PrivateKeyPEM.validatePKCS1`. A modulus under `VaultKey.minimumBits`
    /// is still a cluster key (decision 6); that one error is not a refusal.
    private static func acceptRSA(_ der: SecretBytes) throws {
        do {
            try PrivateKeyPEM.validatePKCS1(der)
        } catch let error as VaultError {
            guard case .invalidKey(.keyTooSmall) = error else { throw map(error) }
        } catch {
            throw KubernetesKeyError.malformed
        }
    }

    private static func parsePKCS8(_ block: KubernetesPEM.Block) throws -> KubernetesPrivateKey {
        do {
            let inner = try PrivateKeyPEM.unwrapPKCS8(block.der)
            block.der.wipe()
            try acceptRSA(inner)
            return .rsaPKCS1(inner)
        } catch let error as VaultError {
            guard case .invalidKey(.unsupportedType) = error else { throw map(error) }
            let parsed = try parsePKCS8EC(block.der)
            block.der.wipe()
            return .ellipticCurve(bits: parsed.bits, scalar: parsed.scalar, point: parsed.point)
        } catch let error as KubernetesKeyError {
            throw error
        } catch {
            throw KubernetesKeyError.malformed
        }
    }

    private static func map(_ error: VaultError) -> KubernetesKeyError {
        guard case .invalidKey(let reason) = error else { return .malformed }
        switch reason {
        case .notPEM: return .notPEM
        case .encrypted: return .encrypted
        case .unsupportedType: return .unsupported
        case .malformedDER, .keyTooSmall, .rejectedBySecurity: return .malformed
        }
    }

    /// SEC1 `ECPrivateKey`: version 1, privateKey OCTET STRING, optional named curve, optional public key.
    private static func parseSEC1(
        _ der: SecretBytes,
        expectedCurve: [UInt8]?
    ) throws -> (bits: Int, scalar: SecretBytes, point: Data) {
        try der.withUnsafeBytes { raw in
            var top = DERReader(raw)
            let sequence = try top.next(expecting: DERReader.sequence)
            guard top.isAtEnd else { throw KubernetesKeyError.malformed }
            var fields = top.reader(over: sequence)
            let version = try fields.next(expecting: DERReader.integer)
            guard version.count == 1, raw[version.lowerBound] == 1 else { throw KubernetesKeyError.malformed }
            let scalarRange = try fields.next(expecting: DERReader.octetString)
            guard !scalarRange.isEmpty else { throw KubernetesKeyError.malformed }
            var curve = expectedCurve
            var pointBytes: [UInt8]?
            while !fields.isAtEnd {
                let element = try fields.next()
                if element.tag == 0xA0 {
                    var inner = fields.reader(over: element.contents)
                    let oid = try inner.next(expecting: DERReader.objectIdentifier)
                    guard inner.isAtEnd else { throw KubernetesKeyError.malformed }
                    let named = Array(raw[oid])
                    if let curve, curve != named { throw KubernetesKeyError.unsupported }
                    curve = named
                } else if element.tag == 0xA1 {
                    var inner = fields.reader(over: element.contents)
                    let bitString = try inner.next(expecting: 0x03)
                    guard inner.isAtEnd, bitString.count >= 2, raw[bitString.lowerBound] == 0 else {
                        throw KubernetesKeyError.malformed
                    }
                    let start = bitString.lowerBound + 1
                    guard raw[start] == 0x04 else { throw KubernetesKeyError.unsupported }
                    pointBytes = Array(raw[start..<bitString.upperBound])
                } else {
                    throw KubernetesKeyError.malformed
                }
            }
            let bits: Int
            if let curve {
                bits = try bitsFromOID(curve)
            } else {
                bits = try bitsFromScalarLength(scalarRange.count)
            }
            let size = (bits + 7) / 8
            guard scalarRange.count <= size else { throw KubernetesKeyError.malformed }
            let scalar = SecretBytes(copying: UnsafeRawBufferPointer(rebasing: raw[scalarRange]))
            let point: Data
            if let pointBytes {
                guard pointBytes.count == 1 + 2 * size else {
                    scalar.wipe()
                    throw KubernetesKeyError.malformed
                }
                point = Data(pointBytes)
            } else {
                point = try KubernetesPrivateKey.publicPoint(scalar, bits: bits)
            }
            return (bits, scalar, point)
        }
    }

    /// PKCS#8 `PrivateKeyInfo` with `id-ecPublicKey` and a named curve. The octet string is SEC1.
    private static func parsePKCS8EC(_ der: SecretBytes) throws -> (bits: Int, scalar: SecretBytes, point: Data) {
        let curve: [UInt8] = try der.withUnsafeBytes { raw in
            var top = DERReader(raw)
            let sequence = try top.next(expecting: DERReader.sequence)
            guard top.isAtEnd else { throw KubernetesKeyError.malformed }
            var fields = top.reader(over: sequence)
            let version = try fields.next(expecting: DERReader.integer)
            guard version.count == 1, raw[version.lowerBound] == 0 else { throw KubernetesKeyError.malformed }
            let algorithm = try fields.next(expecting: DERReader.sequence)
            var algorithmFields = fields.reader(over: algorithm)
            let oid = try algorithmFields.next(expecting: DERReader.objectIdentifier)
            guard Array(raw[oid]) == idECPublicKey else { throw KubernetesKeyError.unsupported }
            let curveOID = try algorithmFields.next(expecting: DERReader.objectIdentifier)
            guard algorithmFields.isAtEnd else { throw KubernetesKeyError.malformed }
            let named = Array(raw[curveOID])
            _ = try bitsFromOID(named)
            return named
        }
        let inner: SecretBytes = try der.withUnsafeBytes { raw in
            var top = DERReader(raw)
            let sequence = try top.next(expecting: DERReader.sequence)
            var fields = top.reader(over: sequence)
            _ = try fields.next(expecting: DERReader.integer)
            _ = try fields.next(expecting: DERReader.sequence)
            let privateKey = try fields.next(expecting: DERReader.octetString)
            if !fields.isAtEnd {
                guard try fields.next().tag == DERReader.contextConstructed0 else {
                    throw KubernetesKeyError.malformed
                }
            }
            guard fields.isAtEnd else { throw KubernetesKeyError.malformed }
            return SecretBytes(copying: fields.slice(privateKey))
        }
        defer { inner.wipe() }
        return try parseSEC1(inner, expectedCurve: curve)
    }

    private static func bitsFromOID(_ oid: [UInt8]) throws -> Int {
        switch oid {
        case prime256v1: 256
        case secp384r1: 384
        case secp521r1: 521
        default: throw KubernetesKeyError.unsupported
        }
    }

    private static func bitsFromScalarLength(_ count: Int) throws -> Int {
        switch count {
        case 32: 256
        case 48: 384
        case 66: 521
        default: throw KubernetesKeyError.unsupported
        }
    }
}

/// `CERTIFICATE` PEM blocks → DER. One block for a client certificate, one or more for a CA bundle.
enum KubernetesCertificatePEM {
    static func ders(in pem: Data, allowMany: Bool) throws -> [Data] {
        let secret = SecretBytes.copying(pem)
        defer { secret.wipe() }
        let blocks = try KubernetesPEM.blocks(in: secret)
        guard !blocks.isEmpty, allowMany || blocks.count == 1 else { throw KubernetesKeyError.malformed }
        return try blocks.map { block in
            guard block.label == "CERTIFICATE" else { throw KubernetesKeyError.unsupported }
            let raw = block.der.withUnsafeBytes { Data($0) }
            let der = acceptedCertificateDER(raw)
            guard SecCertificateCreateWithData(nil, der as CFData) != nil else {
                throw KubernetesKeyError.malformed
            }
            return der
        }
    }

    /// Bytes Security.framework will accept as a certificate.
    ///
    /// A kubeadm CA has been seen whose notAfter is APPLICATION 23 (`0x57`) instead of
    /// UTCTime (`0x17`). `SecCertificateCreateWithData` then returns nil, the import has
    /// no trust anchor, and URLSession cancels the server-trust challenge. The value is
    /// still `YYMMDDHHMMSSZ`. An anchor is trusted because it was set, not because its
    /// own signature verifies, so rewriting that one tag class is enough for
    /// `SecTrustEvaluateWithError`. Any other `0x57` is left alone.
    static func acceptedCertificateDER(_ der: Data) -> Data {
        if SecCertificateCreateWithData(nil, der as CFData) != nil { return der }
        let repaired = repairingApplicationTaggedUTCTime(der)
        if repaired != der, SecCertificateCreateWithData(nil, repaired as CFData) != nil {
            return repaired
        }
        return der
    }

    /// `0x57 0x0d` + 13 bytes `YYMMDDHHMMSSZ` → `0x17` (universal UTCTime).
    static func repairingApplicationTaggedUTCTime(_ der: Data) -> Data {
        var bytes = [UInt8](der)
        var index = 0
        while index + 15 <= bytes.count {
            if bytes[index] == 0x57, bytes[index + 1] == 0x0d {
                let time = bytes[(index + 2)..<(index + 15)]
                let digits = time.dropLast()
                if digits.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }), time.last == 0x5a {
                    bytes[index] = 0x17
                }
            }
            index += 1
        }
        return Data(bytes)
    }

    static func certificates(in pem: Data, allowMany: Bool) throws -> [SecCertificate] {
        try ders(in: pem, allowMany: allowMany).map { der in
            guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
                throw KubernetesKeyError.malformed
            }
            return certificate
        }
    }

    static func applicationLabel(certificateDER der: Data) throws -> Data {
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData),
              let publicKey = SecCertificateCopyKey(certificate)
        else { throw KubernetesKeyError.malformed }
        return try KubernetesPrivateKey.applicationLabel(of: publicKey)
    }
}

extension SecretBytes {
    /// Copies `data` and leaves the source alone. Certificate PEM is not a secret;
    /// a key PEM uses `consuming`, which zeroes its `Data`.
    static func copying(_ data: Data) -> SecretBytes {
        data.withUnsafeBytes { SecretBytes(copying: $0) }
    }
}
