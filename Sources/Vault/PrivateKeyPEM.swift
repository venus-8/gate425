import Foundation

/// PEM → PKCS#1 `RSAPrivateKey` DER, for a GitHub App private key.
///
/// Accepted: exactly one block labelled `RSA PRIVATE KEY` (PKCS#1) or `PRIVATE KEY` (PKCS#8 with
/// `rsaEncryption`, unwrapped to its PKCS#1 payload), with only whitespace around it. Refused:
/// encrypted PEM, any other label or algorithm, PEM headers, bad base64, malformed DER, multi-prime
/// RSA, a modulus under `VaultKey.minimumBits`.
///
/// Works on bytes from start to end: the PEM text never becomes a `String` (a `String`'s storage
/// cannot be zeroed). Intermediate buffers are `SecretBytes`, zeroed when released; the caller
/// owns and wipes the input and the returned DER.
enum PrivateKeyPEM {
    /// A 4096-bit RSA PKCS#8 PEM is about 3.3 KB; anything this large is not a key file.
    static let maximumPEMBytes = 64 * 1024

    /// `rsaEncryption`, 1.2.840.113549.1.1.1.
    static let rsaEncryptionOID: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]

    private static let pkcs1Label = Array("RSA PRIVATE KEY".utf8)
    private static let pkcs8Label = Array("PRIVATE KEY".utf8)
    private static let encryptedPKCS8Label = Array("ENCRYPTED PRIVATE KEY".utf8)

    static func pkcs1DER(fromPEM pem: SecretBytes) throws -> SecretBytes {
        try pem.withUnsafeBytes { try pkcs1DER(fromPEM: $0) }
    }

    static func pkcs1DER(fromPEM pem: UnsafeRawBufferPointer) throws -> SecretBytes {
        guard pem.count <= maximumPEMBytes else { throw VaultError.invalidKey(.notPEM) }
        let blocks: [PEMArmour.Block]
        do {
            blocks = try PEMArmour.blocks(in: pem)
        } catch PEMArmour.Failure.encrypted {
            throw VaultError.invalidKey(.encrypted)
        } catch {
            throw VaultError.invalidKey(.notPEM)
        }
        // A GitHub App key is exactly one block. A second block is not a key file.
        guard blocks.count == 1 else { throw VaultError.invalidKey(.notPEM) }
        let block = blocks[0]
        let der = block.der
        if block.label.elementsEqual(pkcs1Label) {
            try validatePKCS1(der)
            return der
        }
        if block.label.elementsEqual(pkcs8Label) {
            defer { der.wipe() }
            let inner = try unwrapPKCS8(der)
            try validatePKCS1(inner)
            return inner
        }
        der.wipe()
        if block.label.elementsEqual(encryptedPKCS8Label) {
            throw VaultError.invalidKey(.encrypted)
        }
        throw VaultError.invalidKey(.unsupportedType)
    }

    // MARK: - DER

    /// `RSAPrivateKey ::= SEQUENCE { version 0, n, e, d, p, q, dP, dQ, qInv }` filling the buffer.
    /// Version 1 (multi-prime, `otherPrimeInfos`) is refused: GitHub keys are two-prime.
    static func validatePKCS1(_ der: SecretBytes) throws {
        try der.withUnsafeBytes { raw in
            var top = DERReader(raw)
            let sequence = try top.next(expecting: DERReader.sequence)
            guard top.isAtEnd else { throw VaultError.invalidKey(.malformedDER) }
            var fields = top.reader(over: sequence)
            let version = try fields.next(expecting: DERReader.integer)
            guard version.count == 1 else { throw VaultError.invalidKey(.malformedDER) }
            switch raw[version.lowerBound] {
            case 0: break
            case 1: throw VaultError.invalidKey(.unsupportedType)
            default: throw VaultError.invalidKey(.malformedDER)
            }
            let modulus = try fields.next(expecting: DERReader.integer)
            for _ in 0..<7 {
                let integer = try fields.next(expecting: DERReader.integer)
                guard !integer.isEmpty else { throw VaultError.invalidKey(.malformedDER) }
            }
            guard fields.isAtEnd else { throw VaultError.invalidKey(.malformedDER) }
            let bits = try positiveIntegerBits(fields.slice(modulus))
            guard bits >= VaultKey.minimumBits else { throw VaultError.invalidKey(.keyTooSmall(bits: bits)) }
        }
    }

    /// Bit length of a DER INTEGER that must be positive.
    private static func positiveIntegerBits(_ integer: UnsafeRawBufferPointer) throws -> Int {
        guard let first = integer.first, first & 0x80 == 0 else { throw VaultError.invalidKey(.malformedDER) }
        var index = 0
        while index < integer.count, integer[index] == 0 { index += 1 }
        guard index < integer.count else { throw VaultError.invalidKey(.malformedDER) }
        return (integer.count - index - 1) * 8 + (8 - integer[index].leadingZeroBitCount)
    }

    /// `PrivateKeyInfo ::= SEQUENCE { version 0, AlgorithmIdentifier { rsaEncryption, NULL },
    /// privateKey OCTET STRING, attributes [0] OPTIONAL }` → a new buffer with the OCTET STRING's
    /// contents (the PKCS#1 DER). Any other algorithm is `unsupportedType`; version 1
    /// (`OneAsymmetricKey` with a public key) is refused as malformed.
    static func unwrapPKCS8(_ der: SecretBytes) throws -> SecretBytes {
        try der.withUnsafeBytes { raw in
            let malformed = VaultError.invalidKey(.malformedDER)
            var top = DERReader(raw)
            let sequence = try top.next(expecting: DERReader.sequence)
            guard top.isAtEnd else { throw malformed }
            var fields = top.reader(over: sequence)
            let version = try fields.next(expecting: DERReader.integer)
            guard version.count == 1, raw[version.lowerBound] == 0 else { throw malformed }

            let algorithmContents = try fields.next(expecting: DERReader.sequence)
            var algorithm = fields.reader(over: algorithmContents)
            let oid = try algorithm.next(expecting: DERReader.objectIdentifier)
            guard raw[oid].elementsEqual(rsaEncryptionOID) else { throw VaultError.invalidKey(.unsupportedType) }
            let parameters = try algorithm.next(expecting: DERReader.null)
            guard parameters.isEmpty, algorithm.isAtEnd else { throw malformed }

            let privateKey = try fields.next(expecting: DERReader.octetString)
            if !fields.isAtEnd {
                guard try fields.next().tag == DERReader.contextConstructed0 else { throw malformed }
            }
            guard fields.isAtEnd, !privateKey.isEmpty else { throw malformed }
            return SecretBytes(copying: fields.slice(privateKey))
        }
    }
}
