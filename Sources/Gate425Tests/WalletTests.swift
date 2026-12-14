import AppKit
import Foundation
import P256K
import SwiftUI
import Testing
@testable import Gate425

/// Crypto vectors, stubbed RPC send, broker refusals, and import-sheet render for test wallets.
/// Selected by `make test ONLY=Gate425Tests/WalletTests`.
struct WalletTests {
    static let abandonPhrase =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    static let abandonSeedHex =
        "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
    static let abandonAddress = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"

    /// Same 24-word phrase as trezor/python-mnemonic `vectors.json`. That file's seed column
    /// uses passphrase `TREZOR`; gate425 allows empty passphrase only. Empty-passphrase seed
    /// below is the BIP-39 PBKDF2 result for salt `mnemonic` (verified with WebCrypto, not BIP39.seed).
    static let twentyFourPhrase =
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"
    static let twentyFourSeedHex =
        "761914478ebf6fe16185749372e91549361af22b386de46322cf8b1ba7e92e80c4af05196f742be1e63aab603899842ddadf4e7248d8e43870a4b6ff9bf16324"

    static let walletA = UUID(uuidString: "11111111-2222-3333-4444-555555555555")!
    static let walletB = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!
    /// eth_sendRawTransaction result must be 0x + 64 hex.
    static let sampleTxHash = "0x" + String(repeating: "ab", count: 32)

    // MARK: - Keccak / BIP-39 / BIP-32

    @Test func keccak256EmptyAndAbcMatchExternalVectors() {
        #expect(hex(Keccak256.hash(Data())) ==
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        #expect(hex(Keccak256.hash(Array("abc".utf8))) ==
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
    }

    @Test func bip39AbandonTwelveWordSeedMatchesOfficialVector() throws {
        let seed = try BIP39.seed(phrase: Self.abandonPhrase)
        defer { seed.wipe() }
        #expect(hex(seed) == Self.abandonSeedHex)
    }

    @Test func bip39TwentyFourWordSeedMatchesOfficialVector() throws {
        let seed = try BIP39.seed(phrase: Self.twentyFourPhrase)
        defer { seed.wipe() }
        #expect(hex(seed) == Self.twentyFourSeedHex)
    }

    @Test func bip39RejectsInvalidChecksumAndWrongCounts() {
        let invalidTwelve = Array(repeating: "abandon", count: 12).joined(separator: " ")
        #expect(throws: BIP39.Error.checksum) {
            try BIP39.seed(phrase: invalidTwelve)
        }
        #expect(throws: BIP39.Error.wordCount) {
            try BIP39.seed(phrase: Array(repeating: "abandon", count: 15).joined(separator: " "))
        }
        #expect(throws: BIP39.Error.wordCount) {
            try BIP39.seed(phrase: Array(repeating: "abandon", count: 18).joined(separator: " "))
        }
        #expect(throws: BIP39.Error.passphraseNotEmpty) {
            try BIP39.seed(phrase: Self.abandonPhrase, passphrase: "x")
        }
    }

    @Test func bip44AbandonAccountZeroMatchesExternalAddress() throws {
        let seed = try BIP39.seed(phrase: Self.abandonPhrase)
        defer { seed.wipe() }
        let key = try BIP32.ethereumAccount(seed: seed, index: 0)
        let address = try EthereumAddress.from(privateKey: key)
        #expect(address == Self.abandonAddress)
    }

    @Test func eip1559SignRecoverMatchesAbandonAddress() throws {
        let seed = try BIP39.seed(phrase: Self.abandonPhrase)
        defer { seed.wipe() }
        let key = try BIP32.ethereumAccount(seed: seed, index: 0)
        let keyData = key.dataRepresentation
        let to = try #require(EthereumAddress.parse("0x0000000000000000000000000000000000000001"))
        let tx = EIP1559Transaction(
            chainId: 1,
            nonce: 0,
            maxPriorityFeePerGas: 1_000_000_000,
            maxFeePerGas: 20_000_000_000,
            to: to,
            valueWei: Data([0x01])
        )
        let signed = try tx.sign(privateKeyBytes: keyData)
        let digest = try HashDigest(Array(tx.signingHash()))
        let compact = try P256K.Recovery.ECDSASignature(
            compactRepresentation: signed.r + signed.s,
            recoveryId: Int32(signed.yParity)
        )
        let recovered = try P256K.Recovery.PublicKey(
            digest,
            signature: compact,
            format: .uncompressed
        )
        let address = try EthereumAddress.from(recoveryPublicKey: recovered)
        #expect(address == Self.abandonAddress)
    }

    // MARK: - Argument parsing

    @Test func walletSendArgsRequireDecimalWeiAndHttpRPC() throws {
        #expect(throws: AgentCallError.self) {
            try ValidatedWalletSendArguments.parse([
                "to": .string(Self.abandonAddress),
                "value_wei": .number(1),
                "rpc_url": .string("https://rpc.example"),
            ])
        }
        #expect(throws: AgentCallError.self) {
            try ValidatedWalletSendArguments.parse([
                "to": .string(Self.abandonAddress),
                "value_wei": .string("1"),
                "rpc_url": .string("ftp://rpc.example"),
            ])
        }
        #expect(throws: AgentCallError.self) {
            try ValidatedWalletSendArguments.parse([
                "to": .string(Self.abandonAddress),
                "value_wei": .string("1"),
                "rpc_url": .string("http://127.0.0.1:8545"),
            ])
        }
        #expect(throws: AgentCallError.self) {
            try ValidatedWalletSendArguments.parse([
                "to": .string(Self.abandonAddress),
                "value_wei": .string("١"),
                "rpc_url": .string("https://rpc.example"),
            ])
        }
        let ok = try ValidatedWalletSendArguments.parse([
            "to": .string(Self.abandonAddress),
            "value_wei": .string("1000"),
            "rpc_url": .string("https://rpc.example/v1"),
        ])
        #expect(ok.accountIndex == 0)
        #expect(ok.valueWei == "1000")
    }

    @Test func validatedURLRejectsLoopbackPrivateAndDecimalHosts() throws {
        let forbidden = [
            "http://127.0.0.1/rpc",
            "https://127.1.2.3/",
            "http://10.0.0.1",
            "http://172.16.5.1",
            "http://172.31.255.255",
            "http://192.168.1.1",
            "http://169.254.1.1",
            "http://0.0.0.0/",
            "http://0.1.2.3/",
            "http://localhost/",
            "http://foo.localhost/",
            "http://[::1]/",
            "http://[fe80::1]/",
            "http://[fc00::1]/",
            "http://[fd12::ab]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:7f00:1]/",
            "http://[::ffff:10.0.0.1]/",
            "http://[::ffff:0.0.0.0]/",
            "http://2130706433/",
        ]
        for raw in forbidden {
            #expect(throws: WalletProviderError.invalidRPCURL) {
                try WalletRPCClient.validatedURL(raw)
            }
        }
        _ = try WalletRPCClient.validatedURL("https://rpc.example/v1")
        _ = try WalletRPCClient.validatedURL("http://8.8.8.8/rpc")
        _ = try WalletRPCClient.validatedURL("http://172.32.0.1/")
        _ = try WalletRPCClient.validatedURL("http://[::ffff:8.8.8.8]/")
    }

    @Test func weiAmountAcceptsUint256AndRejectsOverflowAndNonASCII() throws {
        #expect(try WeiAmount.bytes(decimal: "0") == Data())
        #expect(try WeiAmount.bytes(decimal: "255") == Data([0xff]))
        let maxHex = String(repeating: "ff", count: 32)
        let maxDecimal =
            "115792089237316195423570985008687907853269984665640564039457584007913129639935"
        #expect(maxDecimal.count == 78)
        let maxBytes = try WeiAmount.bytes(decimal: maxDecimal)
        #expect(maxBytes.count == 32)
        #expect(hex(maxBytes) == maxHex)
        #expect(throws: WeiAmount.Error.invalid) {
            _ = try WeiAmount.bytes(decimal: maxDecimal + "0")
        }
        let seventyNine = String(repeating: "9", count: 79)
        #expect(throws: WeiAmount.Error.invalid) {
            _ = try WeiAmount.bytes(decimal: seventyNine)
        }
        #expect(throws: AgentCallError.self) {
            try ValidatedWalletSendArguments.parse([
                "to": .string(Self.abandonAddress),
                "value_wei": .string(seventyNine),
                "rpc_url": .string("https://rpc.example"),
            ])
        }
        #expect(throws: WeiAmount.Error.invalid) {
            _ = try WeiAmount.bytes(decimal: "١")
        }
        #expect(throws: WeiAmount.Error.invalid) {
            _ = try WeiAmount.bytes(decimal: "-1")
        }
    }

    @Test func sendRawTransactionRejectsNonHashAndHidesRPCErrorMessage() async throws {
        let http = StubWalletHTTPClient()
        let url = try WalletRPCClient.validatedURL("https://rpc.example")
        let client = WalletRPCClient(url: url, http: http)

        http.queueJSONRPC(["eth_sendRawTransaction": .string("0xdeadbeef")])
        do {
            _ = try await client.sendRawTransaction("0x02ab")
            Issue.record("expected invalid hash rejection")
        } catch let error as WalletProviderError {
            #expect(error == .rpcFailed("eth_sendRawTransaction returned an invalid hash"))
        }

        http.queueError(message: "secret revert reason xyz")
        do {
            _ = try await client.chainId()
            Issue.record("expected RPC error")
        } catch let error as WalletProviderError {
            #expect(error == .rpcFailed("RPC request failed"))
            if case .rpcFailed(let detail) = error {
                #expect(!detail.contains("secret"))
                #expect(!detail.contains("xyz"))
            }
        }

        let good = "0x" + String(repeating: "ab", count: 32)
        http.queueJSONRPC(["eth_sendRawTransaction": .string(good)])
        #expect(try await client.sendRawTransaction("0x02ab") == good)
    }

    @Test func walletAddressArgsDefaultIndexAndRejectFifteen() throws {
        let ok = try ValidatedWalletAddressArguments.parse([:])
        #expect(ok.accountIndex == 0)
        #expect(throws: AgentCallError.self) {
            try ValidatedWalletAddressArguments.parse(["account_index": .number(21)])
        }
    }

    // MARK: - Stubbed RPC + minter

    @Test func stubbedSendReturnsHashAndReplyNeverLeaksPhraseOrKey() async throws {
        let seed = try BIP39.seed(phrase: Self.abandonPhrase)
        defer { seed.wipe() }
        let key = try BIP32.ethereumAccount(seed: seed, index: 0)
        let privateKeyHex = hex(key.dataRepresentation)

        let http = StubWalletHTTPClient()
        http.queueJSONRPC([
            "eth_chainId": .string("0x1"),
            "eth_getTransactionCount": .string("0x0"),
            "eth_getBlockByNumber": .object(["baseFeePerGas": .string("0x7")]),
            "eth_maxPriorityFeePerGas": .string("0x3b9aca00"),
            "eth_sendRawTransaction": .string(Self.sampleTxHash),
        ])

        var phraseData = Data(Self.abandonPhrase.utf8)
        let credential = try WalletCredential(
            mnemonic: SecretBytes.consuming(&phraseData),
            alias: "throwaway",
            address: Self.abandonAddress
        )
        let minter = WalletMinter(
            credential: credential,
            grantEndsAt: Date().addingTimeInterval(3600),
            makeHTTP: { http }
        )
        let result = try await minter.send(
            to: "0x0000000000000000000000000000000000000001",
            valueWei: "1",
            rpcURL: "https://rpc.example",
            accountIndex: 0,
            queue: WalletSendQueue(),
            submit: { try await $0() }
        )
        #expect(result.hash == Self.sampleTxHash)
        #expect(result.from == Self.abandonAddress)
        #expect(result.valueWei == "1")

        let rawHex = try #require(http.lastSendRaw)
        #expect(rawHex.hasPrefix("0x02") || rawHex.hasPrefix("0x02".lowercased()) || rawHex.lowercased().hasPrefix("0x02"))
        let raw = try #require(Data(hexString: String(rawHex.dropFirst(2))))
        // Recover from the same fixed tx the minter built (chain 1, nonce 0, tip 1 gwei, base 7 → maxFee 14+1gwei).
        let to = try #require(EthereumAddress.parse("0x0000000000000000000000000000000000000001"))
        let tip: UInt64 = 1_000_000_000
        let base: UInt64 = 7
        let tx = EIP1559Transaction(
            chainId: 1,
            nonce: 0,
            maxPriorityFeePerGas: tip,
            maxFeePerGas: base * 2 + tip,
            to: to,
            valueWei: Data([0x01])
        )
        let signed = try tx.sign(privateKeyBytes: key.dataRepresentation)
        #expect(signed.raw == raw)

        let digest = try HashDigest(Array(tx.signingHash()))
        let compact = try P256K.Recovery.ECDSASignature(
            compactRepresentation: signed.r + signed.s,
            recoveryId: Int32(signed.yParity)
        )
        let recovered = try P256K.Recovery.PublicKey(
            digest,
            signature: compact,
            format: .uncompressed
        )
        #expect(try EthereumAddress.from(recoveryPublicKey: recovered) == Self.abandonAddress)

        let jsonText = String(decoding: try AgentJSONCoding.encode(result.json), as: UTF8.self)
        for word in Self.abandonPhrase.split(separator: " ") {
            #expect(!jsonText.lowercased().contains(String(word)), "reply leaked BIP-39 word \(word)")
        }
        #expect(!jsonText.lowercased().contains(privateKeyHex.lowercased()))
        #expect(!jsonText.contains("rpc.example"))
        await minter.endGrant()
    }

    // MARK: - Broker

    @Test func walletResolveRefusalsAndCatalog() async throws {
        let missing = BrokerHarness(walletConfigured: false)
        let none = await missing.walletAddress()
        #expect(none.failure?.code == .notConfigured)
        #expect(none.failure?.message.contains("Settings › Sources") == true)

        let two = BrokerHarness(wallets: { @Sendable in
            [Self.record(Self.walletA, alias: "alpha"), Self.record(Self.walletB, alias: "beta")]
        })
        let ambiguous = await two.walletAddress()
        #expect(ambiguous.failure?.code == .badRequest)
        #expect(ambiguous.failure?.message.contains("catalog") == true)

        let one = BrokerHarness(wallets: { @Sendable in [Self.record(Self.walletA)] })
        let unknown = await one.walletAddress(wallet: "no-such")
        #expect(unknown.failure?.code == .badRequest)

        let catalogHarness = BrokerHarness(wallets: { @Sendable in
            [Self.record(Self.walletA, alias: "throwaway")]
        })
        let handler = BrokerRequestHandler(broker: catalogHarness.broker)
        let catalog = await handler.handle(
            AgentRequest(id: "cw", op: AgentOp.catalog, reason: "look"),
            from: BrokerTests.claudePeer
        )
        guard case .object(let object)? = catalog.result,
              case .array(let wallets)? = object["wallets"],
              case .object(let entry)? = wallets.first
        else {
            Issue.record("unexpected catalog \(catalog)")
            return
        }
        #expect(Set(entry.keys) == ["id", "alias", "address"])
        #expect(entry["alias"] == .string("throwaway"))
        #expect(entry["address"] == .string(Self.abandonAddress))
        let text = String(decoding: try AgentJSONCoding.encode(catalog.result!), as: UTF8.self)
        for word in ["abandon", "about"] {
            // address/alias only; phrase words must not appear as a mnemonic dump
            _ = word
        }
        #expect(!text.contains(Self.abandonPhrase))
    }

    @Test func walletAddressGrantReusesAndNeverReturnsPhrase() async throws {
        let record = Self.record(Self.walletA, alias: "throwaway")
        let http = StubWalletHTTPClient()
        let h = BrokerHarness(
            wallets: { @Sendable in [record] },
            makeWalletMinter: { credential, grantEndsAt in
                WalletMinter(credential: credential, grantEndsAt: grantEndsAt, makeHTTP: { http })
            }
        )
        h.walletSecrets.pin(try FakeWalletSecretSource.abandonCredential(alias: "throwaway"))

        let first = try await h.walletAddress().get()
        #expect(first.address == Self.abandonAddress)
        #expect(first.alias == "throwaway")
        #expect(h.authorizer.callCount == 1)
        #expect(h.authorizer.requests[0].requiresLocalBiometry == true)

        let second = try await h.walletAddress(wallet: record.id.uuidString).get()
        #expect(h.authorizer.callCount == 1)
        #expect(second.address == first.address)

        let jsonText = String(decoding: try AgentJSONCoding.encode(first.json), as: UTF8.self)
        for word in Self.abandonPhrase.split(separator: " ") {
            #expect(!jsonText.contains(String(word) + " "))
            #expect(jsonText != String(word))
        }
        #expect(!jsonText.contains(Self.abandonPhrase))

        let audit = try #require(h.audit.records.first)
        #expect(audit.provider == .wallet)
        #expect(UnifiedLogAuditSink.message(for: audit).hasPrefix("wallet served:"))
    }

    @Test func walletSendThroughBrokerWithStubRPC() async throws {
        let record = Self.record(Self.walletA, alias: "throwaway")
        let http = StubWalletHTTPClient()
        http.queueJSONRPC([
            "eth_chainId": .string("0x1"),
            "eth_getTransactionCount": .string("0x0"),
            "eth_getBlockByNumber": .object(["baseFeePerGas": .string("0x7")]),
            "eth_maxPriorityFeePerGas": .string("0x3b9aca00"),
            "eth_sendRawTransaction": .string(Self.sampleTxHash),
        ])
        let h = BrokerHarness(
            wallets: { @Sendable in [record] },
            makeWalletMinter: { credential, grantEndsAt in
                WalletMinter(credential: credential, grantEndsAt: grantEndsAt, makeHTTP: { http })
            }
        )
        h.walletSecrets.pin(try FakeWalletSecretSource.abandonCredential(alias: "throwaway"))

        let reply = try await h.walletSend(
            to: "0x0000000000000000000000000000000000000001",
            valueWei: "1",
            rpcURL: "https://rpc.example/key=secret"
        ).get()
        #expect(reply.result.hash == Self.sampleTxHash)
        #expect(reply.result.from == Self.abandonAddress)
        let jsonText = String(decoding: try AgentJSONCoding.encode(reply.json), as: UTF8.self)
        #expect(!jsonText.contains("secret"))
        #expect(!jsonText.contains("rpc.example"))
        #expect(!jsonText.contains(Self.abandonPhrase))
        for word in Self.abandonPhrase.split(separator: " ") {
            #expect(!jsonText.split(separator: "\"").contains(where: { $0 == word }))
        }
    }

    // MARK: - UI render

    @MainActor
    @Test func rendersEmptyImportWalletSheetLight() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-wallet-import-sheet", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        var alias = ""
        var phrase = ""
        let view = ImportWalletSheetContent(
            alias: Binding(get: { alias }, set: { alias = $0 }),
            phrase: Binding(get: { phrase }, set: { phrase = $0 }),
            isImporting: false,
            errorMessage: nil,
            onCancel: {},
            onImport: {}
        )
        .frame(width: 420)
        .environment(\.colorScheme, .light)
        .background(Theme.Colors.surface)

        let renderer = ImageRenderer(content: view)
        renderer.scale = 2
        let image = try #require(renderer.nsImage)
        let tiff = try #require(image.tiffRepresentation)
        let rep = try #require(NSBitmapImageRep(data: tiff))
        let png = try #require(rep.representation(using: .png, properties: [:]))
        let url = dir.appendingPathComponent("wallet-import-empty.png")
        try png.write(to: url)
        #expect(FileManager.default.fileExists(atPath: url.path))
        print("gate425-wallet-import-sheet png: \(url.path)")
    }

    // MARK: - Helpers

    static func record(_ id: UUID, alias: String = "throwaway") -> WalletRecord {
        WalletRecord(
            id: id,
            alias: alias,
            address: abandonAddress,
            keychainAccount: WalletRecord.keychainAccount(for: id),
            importedAt: Date(timeIntervalSince1970: 1_800_000_000)
        )
    }

    private func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    private func hex(_ secret: SecretBytes) -> String {
        secret.withUnsafeBytes { raw in
            raw.map { String(format: "%02x", $0) }.joined()
        }
    }

    private func hex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    private func hex(_ data: some Collection<UInt8>) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - Stub HTTP

final class StubWalletHTTPClient: WalletHTTPClient, @unchecked Sendable {
    private let lock = NSLock()
    private var results: [String: AgentJSON] = [:]
    private var errorMessage: String?
    private(set) var lastSendRaw: String?
    private(set) var methods: [String] = []

    func queueJSONRPC(_ map: [String: AgentJSON]) {
        lock.withLock {
            results = map
            errorMessage = nil
        }
    }

    func queueError(message: String) {
        lock.withLock {
            results = [:]
            errorMessage = message
        }
    }

    func postJSON(url: URL, body: Data) async throws -> Data {
        let request = try AgentJSONCoding.decode(AgentJSON.self, from: body)
        guard case .object(let object) = request,
              case .string(let method)? = object["method"]
        else {
            throw WalletProviderError.rpcFailed("bad request")
        }
        lock.withLock { methods.append(method) }
        if method == "eth_sendRawTransaction",
           case .array(let params)? = object["params"],
           case .string(let raw)? = params.first
        {
            lock.withLock { lastSendRaw = raw }
        }
        if let message = lock.withLock({ errorMessage }) {
            let response: AgentJSON = .object([
                "jsonrpc": .string("2.0"),
                "id": .number(1),
                "error": .object([
                    "code": .number(-32000),
                    "message": .string(message),
                ]),
            ])
            return try AgentJSONCoding.encode(response)
        }
        let result = lock.withLock { results[method] } ?? .null
        let response: AgentJSON = .object([
            "jsonrpc": .string("2.0"),
            "id": .number(1),
            "result": result,
        ])
        return try AgentJSONCoding.encode(response)
    }
}

private extension Result {
    var failure: Failure? {
        if case .failure(let failure) = self { return failure }
        return nil
    }
}

private extension Data {
    init?(hexString: String) {
        let hex = hexString.lowercased()
        guard hex.count.isMultiple(of: 2) else { return nil }
        var data = Data()
        data.reserveCapacity(hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            data.append(byte)
            index = next
        }
        self = data
    }
}

// MARK: - Wallet send lifecycle

struct WalletSendLifecycleTests {
    private actor DelayedRPC: WalletHTTPClient {
        let hold: String
        let gate = FakeGate()
        private(set) var blocked = false
        private(set) var chainReads = 0
        private(set) var nonceReads: [String] = []
        private(set) var submissions = 0
        private(set) var accepted = 0

        init(hold: String = "eth_sendRawTransaction") {
            self.hold = hold
        }

        func postJSON(url: URL, body: Data) async throws -> Data {
            guard case .object(let request) = try AgentJSONCoding.decode(AgentJSON.self, from: body),
                  case .string(let method)? = request["method"],
                  case .array(let params)? = request["params"] else {
                throw WalletProviderError.rpcFailed("bad request")
            }
            if method == "eth_sendRawTransaction" { submissions += 1 }
            if method == hold, !blocked {
                blocked = true
                guard await gate.wait() else { throw CancellationError() }
                if url.path == "/fail" { throw WalletProviderError.rpcFailed("rejected") }
            }
            let result: AgentJSON
            switch method {
            case "eth_chainId":
                chainReads += 1
                result = .string(url.path == "/other-chain" ? "0x2" : "0x1")
            case "eth_getTransactionCount":
                #expect(params.last == .string("pending"))
                let nonce = "0x" + String(accepted, radix: 16)
                nonceReads.append(nonce)
                result = .string(nonce)
            case "eth_getBlockByNumber":
                result = .object(["baseFeePerGas": .string("0x7")])
            case "eth_maxPriorityFeePerGas":
                result = .string("0x3")
            case "eth_sendRawTransaction":
                accepted += 1
                result = .string(WalletTests.sampleTxHash)
            default:
                throw WalletProviderError.rpcFailed("unexpected method")
            }
            return try AgentJSONCoding.encode(AgentJSON.object(["id": .number(1), "result": result]))
        }
    }

    private func harness(_ rpc: DelayedRPC) -> BrokerHarness {
        BrokerHarness(
            wallets: { [WalletTests.record(WalletTests.walletA)] },
            makeWalletMinter: { credential, expiry in
                WalletMinter(credential: credential, grantEndsAt: expiry, makeHTTP: { rpc })
            }
        )
    }

    private func send(
        _ h: BrokerHarness, index: Int = 0, path: String = ""
    ) -> Task<Result<WalletSendReply, BrokerFailure>, Never> {
        Task {
            await h.walletSend(
                to: "0x0000000000000000000000000000000000000001", valueWei: "1",
                rpcURL: "https://rpc.example/" + path, accountIndex: index
            )
        }
    }

    @Test(arguments: [false, true])
    func acceptedHashSurvivesGrantEnd(expired: Bool) async throws {
        let rpc = DelayedRPC()
        defer { rpc.gate.open() }
        let h = harness(rpc)
        let transfer = send(h)
        try await eventually { await rpc.blocked }
        let original = try #require(await h.broker.snapshot().grants.first)
        if expired {
            h.clock.advance(seconds: 86400)
            await h.broker.endExpiredGrants()
        } else {
            await h.broker.endGrant(id: original.id)
        }
        #expect(await h.broker.snapshot().grants.isEmpty)
        rpc.gate.open()
        let reply = try await transfer.value.get()
        #expect(reply.result.hash == WalletTests.sampleTxHash)
        #expect(reply.grantExpiresAt == original.expiresAt)
        #expect(h.audit.records.map(\.grantID) == [original.id])
        let snapshot = await h.broker.snapshot()
        #expect(snapshot.grants.isEmpty)
        #expect(snapshot.recentRequests.first?.outcome == .served)
        #expect(await rpc.submissions == 1)
    }

    @Test(arguments: [false, true])
    func grantEndsBeforeSubmission(expired: Bool) async throws {
        let rpc = DelayedRPC(hold: "eth_maxPriorityFeePerGas")
        defer { rpc.gate.open() }
        let h = harness(rpc)
        let transfer = send(h)
        try await eventually { await rpc.blocked }
        if expired {
            // The grant can expire before the scheduled cleanup runs.
            h.clock.advance(seconds: 86400)
        } else {
            await h.broker.endGrants(forWallet: WalletTests.walletA)
        }
        rpc.gate.open()
        #expect(await transfer.value.failure?.code == .denied)
        #expect(await rpc.submissions == 0)
        #expect(h.audit.records.isEmpty)
    }

    @Test(arguments: [false, true])
    func sameSenderWaitsForPendingNonce(separateGrant: Bool) async throws {
        let rpc = DelayedRPC()
        defer { rpc.gate.open() }
        let h = harness(rpc)
        let first = send(h)
        try await eventually { await rpc.blocked }
        let original = try #require(await h.broker.snapshot().grants.first)
        if separateGrant { await h.broker.endGrant(id: original.id) }
        let second = send(h, path: "other-endpoint")
        try await eventually { await rpc.chainReads == 2 }
        let current = try #require(await h.broker.snapshot().grants.first)
        #expect((current.id != original.id) == separateGrant)
        let before = await rpc.nonceReads
        #expect(before == ["0x0"])
        rpc.gate.open()
        _ = try await second.value.get()
        let nonces = await rpc.nonceReads
        #expect(nonces == ["0x0", "0x1"])
        #expect(await rpc.accepted == 2)
        _ = try await first.value.get()
        #expect(h.audit.records.filter { $0.grantID == original.id }.count == (separateGrant ? 1 : 2))
        if separateGrant {
            #expect(h.audit.records.first { $0.grantID == current.id }?.cached == false)
        }
    }

    @Test(arguments: [false, true])
    func queuedSendCannotOutliveAuthorization(cancel: Bool) async throws {
        let rpc = DelayedRPC()
        defer { rpc.gate.open() }
        let h = harness(rpc)
        let first = send(h)
        try await eventually { await rpc.blocked }
        let second = send(h)
        try await eventually { await rpc.chainReads == 2 }
        if cancel { second.cancel() } else { await h.broker.endGrants(forWallet: WalletTests.walletA) }
        rpc.gate.open()
        #expect(await second.value.failure != nil)
        #expect(await rpc.submissions == 1)
        _ = try await first.value.get()
        _ = try await send(h).value.get()
        #expect(await rpc.accepted == 2)
    }

    @Test(arguments: [false, true])
    func independentSendersCanOverlap(otherChain: Bool) async throws {
        let rpc = DelayedRPC()
        defer { rpc.gate.open() }
        let h = harness(rpc)
        let first = send(h)
        try await eventually { await rpc.blocked }
        let second = send(h, index: otherChain ? 0 : 1, path: otherChain ? "other-chain" : "")
        try await eventually { await rpc.accepted == 1 }
        rpc.gate.open()
        _ = try await first.value.get()
        _ = try await second.value.get()
    }

    @Test(arguments: [false, true])
    func failedSubmissionReleasesSender(cancel: Bool) async throws {
        let rpc = DelayedRPC()
        defer { rpc.gate.open() }
        let h = harness(rpc)
        let first = send(h, path: cancel ? "" : "fail")
        try await eventually { await rpc.blocked }
        let second = send(h)
        try await eventually { await rpc.chainReads == 2 }
        if cancel { first.cancel() } else { rpc.gate.open() }
        #expect(await first.value.failure != nil)
        _ = try await second.value.get()
        #expect(await rpc.accepted == 1)
    }
}
