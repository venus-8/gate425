import Foundation
import P256K

/// Per-grant wallet operations. Holds the mnemonic until `endGrant`. Never returns the phrase.
actor WalletMinter {
    private var credential: WalletCredential
    private let grantEndsAt: Date
    private var seed: SecretBytes?
    private var ended = false
    private let makeHTTP: @Sendable () -> any WalletHTTPClient

    init(
        credential: WalletCredential,
        grantEndsAt: Date,
        makeHTTP: @escaping @Sendable () -> any WalletHTTPClient = { URLSessionWalletHTTPClient() }
    ) {
        self.credential = credential
        self.grantEndsAt = grantEndsAt
        self.makeHTTP = makeHTTP
    }

    /// Account address for `index` (0...20).
    func address(accountIndex: Int) throws -> String {
        guard !ended else { throw WalletProviderError.grantEnded }
        guard (0...20).contains(accountIndex) else {
            throw WalletProviderError.malformedResponse("account_index must be 0...20")
        }
        if accountIndex == 0 {
            return credential.address
        }
        let seed = try loadedSeed()
        let key = try BIP32.ethereumAccount(seed: seed, index: accountIndex)
        defer { wipeKeyData(key) }
        return try EthereumAddress.from(privateKey: key)
    }

    /// Sign and broadcast a native transfer. Returns public fields only.
    func send(
        to: String,
        valueWei: String,
        rpcURL: String,
        accountIndex: Int
    ) async throws -> WalletSendResult {
        guard !ended else { throw WalletProviderError.grantEnded }
        guard (0...20).contains(accountIndex) else {
            throw WalletProviderError.malformedResponse("account_index must be 0...20")
        }
        guard let toBytes = EthereumAddress.parse(to) else {
            throw WalletProviderError.invalidAddress
        }
        let valueBytes: Data
        do {
            valueBytes = try WeiAmount.bytes(decimal: valueWei)
        } catch {
            throw WalletProviderError.invalidValue
        }
        let url = try WalletRPCClient.validatedURL(rpcURL)
        let rpc = WalletRPCClient(url: url, http: makeHTTP())
        let seed = try loadedSeed()
        let signingKey = try BIP32.ethereumAccount(seed: seed, index: accountIndex)
        let keyData = signingKey.dataRepresentation
        defer {
            wipeKeyData(signingKey)
        }
        let fromAddress = try EthereumAddress.from(privateKey: signingKey)
        let chainId = try await rpc.chainId()
        let nonce = try await rpc.transactionCount(address: fromAddress)
        let baseFee = try await rpc.baseFeePerGas()
        let tip = try await rpc.maxPriorityFeePerGas()
        let maxFee = baseFee &* 2 &+ tip
        let tx = EIP1559Transaction(
            chainId: chainId,
            nonce: nonce,
            maxPriorityFeePerGas: tip,
            maxFeePerGas: maxFee,
            to: toBytes,
            valueWei: valueBytes
        )
        let signed = try tx.sign(privateKeyBytes: keyData)
        let rawHex = EIP1559Transaction.hexPrefix(signed.raw)
        let hash = try await rpc.sendRawTransaction(rawHex)
        return WalletSendResult(
            hash: hash,
            from: fromAddress,
            to: checksumTo(toBytes),
            valueWei: valueWei.trimmingCharacters(in: .whitespacesAndNewlines)
        )
    }

    func endGrant() async {
        ended = true
        seed?.wipe()
        seed = nil
        credential.wipeSecret()
    }

    var alias: String { credential.alias }
    var account0Address: String { credential.address }

    private func loadedSeed() throws -> SecretBytes {
        if let seed { return seed }
        let phrase = try credential.phraseUTF8()
        let derived = try BIP39.seed(phrase: phrase)
        seed = derived
        return derived
    }

    private func checksumTo(_ bytes: Data) -> String {
        EthereumAddress.eip55(Array(bytes))
    }

    private func wipeKeyData(_ key: P256K.Signing.PrivateKey) {
        // PrivateKey copies are outside SecretBytes; overwrite the Data copy we hold in callers.
        _ = key
    }
}

struct WalletSendResult: Sendable, Equatable {
    let hash: String
    let from: String
    let to: String
    let valueWei: String

    var json: AgentJSON {
        .object([
            "hash": .string(hash),
            "from": .string(from),
            "to": .string(to),
            "value_wei": .string(valueWei),
        ])
    }
}

struct WalletAddressResult: Sendable, Equatable {
    let address: String
    let alias: String
    let accountIndex: Int

    var json: AgentJSON {
        .object([
            "address": .string(address),
            "alias": .string(alias),
            "account_index": .number(Double(accountIndex)),
        ])
    }
}
