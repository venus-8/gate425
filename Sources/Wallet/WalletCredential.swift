import Foundation

/// BIP-39 mnemonic for one wallet. Serialises to a keychain blob. Phrase never appears in description.
struct WalletCredential: Sendable {
    /// UTF-8 mnemonic sentence (single spaces). Wiped with the grant / after store.
    let mnemonic: SecretBytes
    let alias: String
    /// Account-0 EIP-55 address captured at import.
    let address: String

    enum ValidationError: Error, Equatable, Sendable {
        case emptyMnemonic
        case emptyAlias
        case invalidAlias
        case invalidMnemonic
        case emptyAddress
    }

    init(mnemonic: SecretBytes, alias: String, address: String) throws {
        guard mnemonic.count > 0, !mnemonic.isZeroed else { throw ValidationError.emptyMnemonic }
        let addr = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !addr.isEmpty, EthereumAddress.parse(addr) != nil else {
            throw ValidationError.emptyAddress
        }
        self.mnemonic = mnemonic
        self.alias = try Self.requireAlias(alias)
        self.address = addr
    }

    /// JSON `{mnemonic, alias, address}` as SecretBytes.
    func serialize() throws -> SecretBytes {
        guard let phrase = utf8String(mnemonic), !phrase.isEmpty else {
            throw ValidationError.emptyMnemonic
        }
        let object: [String: String] = [
            "mnemonic": phrase,
            "alias": alias,
            "address": address,
        ]
        var data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        return SecretBytes.consuming(&data)
    }

    static func deserialize(_ blob: SecretBytes) throws -> WalletCredential {
        let object: [String: Any] = try blob.withUnsafeBytes { raw in
            guard raw.count > 0,
                  let json = try JSONSerialization.jsonObject(with: Data(raw)) as? [String: Any]
            else {
                throw WalletProviderError.malformedResponse("wallet blob is not a JSON object")
            }
            return json
        }
        guard let phrase = object["mnemonic"] as? String, !phrase.isEmpty else {
            throw WalletProviderError.malformedResponse("wallet blob missing mnemonic")
        }
        guard let alias = object["alias"] as? String else {
            throw WalletProviderError.malformedResponse("wallet blob missing alias")
        }
        guard let address = object["address"] as? String else {
            throw WalletProviderError.malformedResponse("wallet blob missing address")
        }
        var phraseData = Data(phrase.utf8)
        let secret = SecretBytes.consuming(&phraseData)
        return try WalletCredential(mnemonic: secret, alias: alias, address: address)
    }

    func withAlias(_ alias: String) throws -> WalletCredential {
        try WalletCredential(mnemonic: mnemonic, alias: alias, address: address)
    }

    func wipeSecret() {
        mnemonic.wipe()
    }

    /// Phrase string for derivation only; caller must not log or return it.
    func phraseUTF8() throws -> String {
        guard let phrase = utf8String(mnemonic), !phrase.isEmpty else {
            throw ValidationError.emptyMnemonic
        }
        return phrase
    }

    private static func requireAlias(_ alias: String) throws -> String {
        do {
            guard let value = try VaultConfig.normalizedAlias(alias) else {
                throw ValidationError.emptyAlias
            }
            return value
        } catch is ValidationError {
            throw ValidationError.emptyAlias
        } catch {
            throw ValidationError.invalidAlias
        }
    }
}

extension WalletCredential: CustomStringConvertible, CustomDebugStringConvertible {
    var description: String {
        "WalletCredential(alias: \(alias), address: \(address), mnemonic: <redacted>)"
    }

    var debugDescription: String { description }
}

private func utf8String(_ secret: SecretBytes) -> String? {
    secret.withUnsafeBytes { raw in
        guard raw.count > 0 else { return "" }
        return String(bytes: raw, encoding: .utf8)
    }
}
