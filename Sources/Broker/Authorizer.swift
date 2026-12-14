import Foundation

/// What a verified authorization hands the broker to open the key in the vault. An enum so the
/// phone authorizer adds its own case; the broker switches over it where it loads the key.
///
/// Single-use: an unlock the broker does not consume (the key is already loaded, the request
/// timed out, another leg won the race) is `discard()`ed, so an evaluated context never lingers.
enum KeyUnlock: Sendable {
    /// An `LAContext` evaluated with `.deviceOwnerAuthenticationWithBiometrics` on this Mac.
    case biometric(VaultAuthorization)
    /// K, released by the paired iPhone after Face ID, which opens a phone-sealed key.
    /// Zeroed by the vault on load, or here on discard.
    case phone(SecretBytes)
    /// The owner approved (on the phone) but nothing that opens the key came with it: valid only
    /// while the key is already in memory. The broker refuses it otherwise.
    case approvalOnly

    func discard() {
        switch self {
        case .biometric(let authorization):
            authorization.invalidate()
        case .phone(let key):
            key.wipe()
        case .approvalOnly:
            break
        }
    }
}

enum AuthorizationOutcome: Sendable {
    /// The owner confirmed this request; the grant may be issued.
    case verified(KeyUnlock)
    /// The owner refused, cancelled, or the check failed.
    case denied
    /// This authorizer cannot ask anyone right now (no enrolled biometry, no paired phone).
    case unavailable
    /// The authorizer's own deadline passed with no answer (the phone's 120 s request expiry).
    case timeout

    /// Releases the unlock of a verified outcome that will not be used.
    func discardUnlock() {
        if case .verified(let unlock) = self { unlock.discard() }
    }

    var isVerified: Bool {
        if case .verified = self { return true }
        return false
    }
}

/// What the owner is asked to confirm. Everything here is derived by the app (identity from the
/// kernel, permissions resolved against the signed normal tier, TTL clamped), except
/// `unverifiedReason`, which is the agent's own text after `AgentReasonText.sanitize`.
struct AuthorizationRequest: Sendable, Equatable, Identifiable {
    let id: UUID
    /// Policy key of the AI product (`claude`, `grok`, …).
    let clientProduct: String
    /// The classifier's display name (`Claude Code`).
    let clientName: String
    /// One line about the process the classifier attributed the call to (its path, or the
    /// interpreter and script). Display only.
    let processChain: String
    /// From `LOCAL_PEERPID`; informational (racy), never used to decide.
    let agentPID: Int32?
    /// Lowercased GitHub owner the grant is for.
    let owner: String
    /// This request's repositories; `["*"]` is owner-wide.
    let repositories: [String]
    /// This request's effective permissions (name → `read`/`write`/`admin`).
    let permissions: [String: String]
    /// Lifetime of the grant being asked for.
    let ttlHours: Int
    /// The agent's `reason`, sanitised. UNTRUSTED: shown as the agent's claim, never interpreted,
    /// and never put into a system authentication sheet.
    let unverifiedReason: String?
    /// GitHub App id when the request named an App before mint. Nil when resolved at mint.
    let appID: String?
    /// Alias of that App when set. Nil when unknown or the request omitted `app`.
    let appAlias: String?
    /// Why this request is broad. Empty → normal screen 7; non-empty → screen 7b.
    let broadReasons: [BroadReason]
    let importantSource: Bool
    /// Paired relay display name when this request arrived over the remote gate. From the
    /// gate's `paired-relays` record, never from a relay-sent field. `nil` for local callers. E3
    /// shows it on the sheet; Equatable includes it.
    let relayHost: String?
    /// Paired relay id for Grant / GrantSummary provenance when issued for a relayed caller.
    /// Not in `GrantKey` (2026-12-07). `nil` locally. Distinct from `relayHost` (display name).
    let host: String?
    /// GitHub owner/App, or one Infisical identity. Default is GitHub from `owner` / `appID`.
    let subject: GrantSubject
    /// Infisical alias captured when the sheet was built. Nil for GitHub and for an identity
    /// imported without an alias. Issue compares this to the keychain blob, not a later read
    /// of UserDefaults.
    let infisicalAlias: String?
    /// Infisical `displayHost` captured when the sheet was built. Nil for GitHub. The sheet shows
    /// it under the label; issue compares it to the blob host.
    let infisicalDisplayHost: String?
    /// Kubernetes alias captured when the sheet was built. Nil for GitHub / Infisical. Issue
    /// compares this (and server host / namespace / SA) to the keychain blob.
    let kubernetesAlias: String?
    /// Display server host from the UserDefaults record at sheet time.
    let kubernetesServerHost: String?
    let kubernetesNamespace: String?
    let kubernetesServiceAccount: String?
    /// R2 alias captured when the sheet was built. Issue compares it to the keychain blob.
    let r2Alias: String?
    /// Wallet alias captured when the sheet was built. Issue compares it to the keychain blob.
    let walletAlias: String?
    /// KV source uid (`kv_7f3a9c`) captured when the sheet was built. Names only: the sheet
    /// and the grant never carry a value.
    let kvUID: String?
    /// Key names the agent asked for in this `kv_env` call, for the sheet.
    let kvRequestedKeys: [String]
    /// Minutes snapshot for an R2 login. Nil for GitHub / Infisical / Kubernetes / wallet (hours).
    let ttlMinutes: Int?

    init(
        id: UUID,
        clientProduct: String,
        clientName: String,
        processChain: String,
        agentPID: Int32?,
        owner: String,
        repositories: [String],
        permissions: [String: String],
        ttlHours: Int,
        unverifiedReason: String?,
        appID: String? = nil,
        appAlias: String? = nil,
        broadReasons: [BroadReason] = [],
        relayHost: String? = nil,
        host: String? = nil,
        subject: GrantSubject? = nil,
        infisicalAlias: String? = nil,
        infisicalDisplayHost: String? = nil,
        kubernetesAlias: String? = nil,
        kubernetesServerHost: String? = nil,
        kubernetesNamespace: String? = nil,
        kubernetesServiceAccount: String? = nil,
        r2Alias: String? = nil,
        walletAlias: String? = nil,
        kvUID: String? = nil,
        kvRequestedKeys: [String] = [],
        ttlMinutes: Int? = nil,
        importantSource: Bool = false
    ) {
        self.id = id
        self.clientProduct = clientProduct
        self.clientName = clientName
        self.processChain = processChain
        self.agentPID = agentPID
        self.owner = owner
        self.repositories = repositories
        self.permissions = permissions
        self.ttlHours = ttlHours
        self.unverifiedReason = unverifiedReason
        self.appID = appID
        self.appAlias = appAlias
        self.broadReasons = broadReasons
        self.importantSource = importantSource
        self.relayHost = relayHost
        self.host = host
        self.subject = subject ?? .github(owner: owner, appID: appID)
        self.infisicalAlias = infisicalAlias
        self.infisicalDisplayHost = infisicalDisplayHost
        self.kubernetesAlias = kubernetesAlias
        self.kubernetesServerHost = kubernetesServerHost
        self.kubernetesNamespace = kubernetesNamespace
        self.kubernetesServiceAccount = kubernetesServiceAccount
        self.r2Alias = r2Alias
        self.walletAlias = walletAlias
        self.kvUID = kvUID
        self.kvRequestedKeys = kvRequestedKeys
        self.ttlMinutes = ttlMinutes
    }

    /// Non-empty `broadReasons` → show the broad-grant sheet (Stitch 7b).
    var isBroad: Bool { !broadReasons.isEmpty }

    /// Infisical, Kubernetes, R2 and wallet open only with Touch ID on this Mac. The phone leg must not
    /// start.
    var requiresLocalBiometry: Bool {
        switch subject {
        case .infisical, .kubernetes, .r2, .wallet, .kv: return true
        case .github: return false
        }
    }

    /// Identity id when this request is an Infisical login; otherwise nil.
    var infisicalIdentityID: UUID? {
        if case .infisical(let identityID) = subject { return identityID }
        return nil
    }

    /// Cluster id when this request is a Kubernetes login; otherwise nil.
    var kubernetesClusterID: UUID? {
        if case .kubernetes(let clusterID) = subject { return clusterID }
        return nil
    }

    /// Profile id when this request is an R2 login; otherwise nil.
    var r2ProfileID: UUID? {
        if case .r2(let profileID) = subject { return profileID }
        return nil
    }

    /// Wallet id when this request is a wallet login; otherwise nil.
    var walletID: UUID? {
        if case .wallet(let walletID) = subject { return walletID }
        return nil
    }

    /// KV source id when this request is a KV login; otherwise nil.
    var kvSourceID: UUID? {
        if case .kv(let sourceID) = subject { return sourceID }
        return nil
    }

    /// Argument of "Log in to %@": GitHub owner, "Infisical · <name>", "Kubernetes · <alias>",
    /// "AWS · <alias>", or "Wallet · <alias>".
    var loginTitleOwner: String {
        switch subject {
        case .github:
            return owner
        case .infisical:
            return "Infisical · \(owner)"
        case .kubernetes:
            return "Kubernetes · \(owner)"
        case .r2:
            return "AWS · \(owner)"
        case .wallet:
            return "Wallet · \(owner)"
        case .kv:
            return "KV · \(owner)"
        }
    }

    /// One line for a system authentication sheet (macOS prefixes it with "Gate425 is trying to").
    /// Only app-derived facts: owner and repository names passed the argument charset check and
    /// the policy; the agent's reason is left out, so nothing free-form the agent wrote appears
    /// inside a sheet the system draws.
    var summary: String {
        switch subject {
        case .infisical:
            let label = "Infisical · \(owner)"
            return String(
                localized: "let \(clientName) get an Infisical token for \(label) for \(String(ttlHours)) h"
            )
        case .kubernetes:
            let label = "Kubernetes · \(owner)"
            return String(
                localized: "let \(clientName) get a Kubernetes token for \(label) for \(String(ttlHours)) h"
            )
        case .r2:
            let minutes = ttlMinutes ?? 0
            let label = "AWS · \(owner)"
            return String(
                localized: "let \(clientName) get an AWS credential for \(label) for \(String(minutes)) min"
            )
        case .wallet:
            let label = "Wallet · \(owner)"
            return String(
                localized: "let \(clientName) use test wallet \(label) for \(String(ttlHours)) h"
            )
        case .kv:
            let label = "KV · \(owner)"
            return String(
                localized: "let \(clientName) read environment secrets from \(label) for \(String(ttlHours)) h"
            )
        case .github:
            break
        }
        // Owner / repo names and permission keys are data; shell copy is localized.
        let scope = repositories == ["*"]
            ? String(localized: "all repositories")
            : repositories.joined(separator: ", ")
        let access = permissions.keys.sorted().map { "\($0): \(permissions[$0] ?? "")" }.joined(separator: ", ")
        let accessText = access.isEmpty ? String(localized: "default permissions") : access
        return String(
            localized: "let \(clientName) get GitHub tokens for \(owner) for \(String(ttlHours)) h (this request: \(scope); \(accessText))"
        )
    }
}

/// Confirms a grant with the owner. A button click is
/// never an authorizer: synthetic clicks are within an agent's reach.
///
/// An implementation should return promptly once its task is cancelled (the broker cancels on its
/// approval deadline, `FirstOfAuthorizer` cancels the losers). Neither waits for that: a leg that
/// ignores cancellation cannot hold a client past its deadline.
protocol Authorizer: Sendable {
    func authorize(_ request: AuthorizationRequest) async -> AuthorizationOutcome
}

/// Several authorizers raced: the first `verified` wins
/// the others are cancelled. A refusal by one leg does not end the race while another is still
/// asking. When every leg has answered without a verification: `denied` if any leg denied, else
/// `timeout` if any timed out, else `unavailable` (the broker answers `no_authorizer`).
struct FirstOfAuthorizer: Authorizer {
    let legs: [any Authorizer]

    func authorize(_ request: AuthorizationRequest) async -> AuthorizationOutcome {
        guard !legs.isEmpty else { return .unavailable }
        let tasks = legs.map { leg in Task { await leg.authorize(request) } }
        let race = AuthorizerRace(legCount: tasks.count) {
            tasks.forEach { $0.cancel() }
        }
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                race.begin(continuation)
                for task in tasks {
                    Task { race.report(await task.value) }
                }
            }
        } onCancel: {
            tasks.forEach { $0.cancel() }
        }
    }
}

/// Shipping Mac authorizer legs. The phone leg is deferred; the on/off switch is a
/// source constant so an agent cannot flip UserDefaults. Keeps phone types and tests compiled.
enum MacAuthorizer {
    /// When false, shipping builds race only Touch ID and do not start the phone host.
    static let phoneLegEnabled = false

    /// Local Touch ID first; phone second only when `phoneLegEnabled` is true.
    static func legs(local: any Authorizer, phone: any Authorizer) -> [any Authorizer] {
        if phoneLegEnabled {
            return [local, phone]
        }
        return [local]
    }
}

/// The legs of a `FirstOfAuthorizer` report in; resolves once. A verified outcome that arrives
/// after the race is resolved has its unlock discarded.
private final class AuthorizerRace: @unchecked Sendable {
    private let lock = NSLock()
    private var remaining: Int
    private var continuation: CheckedContinuation<AuthorizationOutcome, Never>?
    private var resolved = false
    private var sawDenied = false
    private var sawTimeout = false
    private let cancelLegs: @Sendable () -> Void

    init(legCount: Int, cancelLegs: @escaping @Sendable () -> Void) {
        self.remaining = legCount
        self.cancelLegs = cancelLegs
    }

    func begin(_ continuation: CheckedContinuation<AuthorizationOutcome, Never>) {
        lock.withLock { self.continuation = continuation }
    }

    func report(_ outcome: AuthorizationOutcome) {
        let resume: (CheckedContinuation<AuthorizationOutcome, Never>, AuthorizationOutcome)? = lock.withLock {
            remaining -= 1
            guard !resolved, let continuation else {
                outcome.discardUnlock()
                return nil
            }
            switch outcome {
            case .verified:
                resolved = true
                return (continuation, outcome)
            case .denied: sawDenied = true
            case .timeout: sawTimeout = true
            case .unavailable: break
            }
            guard remaining == 0 else { return nil }
            resolved = true
            return (continuation, sawDenied ? .denied : sawTimeout ? .timeout : .unavailable)
        }
        guard let (continuation, result) = resume else { return }
        if result.isVerified { cancelLegs() }
        continuation.resume(returning: result)
    }
}
