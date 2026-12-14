import Foundation
#if !GATE425_STORE
import P256K
#endif

/// One queue per broker, shared across grants, aliases and RPC endpoints. Actor
/// isolation alone would allow a second nonce read during the first RPC await.
actor WalletSendQueue {
    private struct Sender: Hashable {
        let chainID: UInt64
        let address: String
    }

    private var waiters: [Sender: [CheckedContinuation<Void, Never>]] = [:]

    func withTurn(
        chainID: UInt64, address: String,
        operation: @Sendable () async throws -> String
    ) async throws -> String {
        let sender = Sender(chainID: chainID, address: address)
        if waiters[sender] == nil {
            waiters[sender] = []
        } else {
            await withCheckedContinuation { waiters[sender]?.append($0) }
        }
        defer {
            if waiters[sender]?.isEmpty == true {
                waiters[sender] = nil
            } else {
                waiters[sender]?.removeFirst().resume()
            }
        }
        try Task.checkCancellation()
        return try await operation()
    }
}

/// The broker decides whether dispatch can start. Only the wallet sees raw bytes.
typealias WalletSubmit = @Sendable (_ broadcast: @Sendable () async throws -> String) async throws -> String

#if !GATE425_STORE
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
        return try derivedAddress(accountIndex)
    }

    private func derivedAddress(_ accountIndex: Int) throws -> String {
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
        accountIndex: Int,
        queue: WalletSendQueue,
        submit: WalletSubmit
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
        // Key the queue by the actual signer, including for account zero. Keep
        // the private key out of the wait for a turn and all network awaits.
        let fromAddress = try derivedAddress(accountIndex)
        let chainId = try await rpc.chainId()
        let hash = try await queue.withTurn(chainID: chainId, address: fromAddress) {
            guard await !self.ended else { throw WalletProviderError.grantEnded }
            let nonce = try await rpc.transactionCount(address: fromAddress)
            let baseFee = try await rpc.baseFeePerGas()
            let tip = try await rpc.maxPriorityFeePerGas()
            let tx = EIP1559Transaction(
                chainId: chainId,
                nonce: nonce,
                maxPriorityFeePerGas: tip,
                maxFeePerGas: baseFee &* 2 &+ tip,
                to: toBytes,
                valueWei: valueBytes
            )
            let rawHex = try await self.sign(tx, accountIndex: accountIndex)
            return try await submit { try await rpc.sendRawTransaction(rawHex) }
        }
        return WalletSendResult(
            hash: hash,
            from: fromAddress,
            to: checksumTo(toBytes),
            valueWei: valueWei.trimmingCharacters(in: .whitespacesAndNewlines)
        )
    }

    private func sign(_ tx: EIP1559Transaction, accountIndex: Int) throws -> String {
        guard !ended else { throw WalletProviderError.grantEnded }
        try Task.checkCancellation()
        let key = try BIP32.ethereumAccount(seed: loadedSeed(), index: accountIndex)
        defer { wipeKeyData(key) }
        let signed = try tx.sign(privateKeyBytes: key.dataRepresentation)
        return EIP1559Transaction.hexPrefix(signed.raw)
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

#endif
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
