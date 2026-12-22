import Foundation

/// The AI product behind a verified client identity, as a catalog/audit key (`claude`, `grok`, …).
///
/// Only `AgentClientIdentity.Kind.agentCLI` maps to a product: that identity's `displayName` is
/// the classifier's own `KnownAgentCLI.displayName` (a fixed table), never caller-chosen data.
/// Every other kind (`application`, `executable`, `interpreter`, `terminal`, `unattributed`) has
/// no product. The product is not in the grant key: recognised AI products share
/// `ai` caller class; everything else shares `unattributed`. As of 2026-12-07 neither class is
/// in the key either — both reuse one subject login; class stays on the audit / recent row.
enum ClientProduct {
    /// `KnownAgentCLI.displayName` → product key. `everyKnownAgentCLIHasAProduct` fails when the
    /// classifier learns a CLI this table does not name, so the mapping is a decision, not a gap.
    static let policyKeyByAgentCLI: [String: String] = [
        "Claude Code": "claude",
        "Codex": "codex",
        "Grok": "grok",
        "Cursor Agent": "cursor",
        "Gemini CLI": "gemini",
        "Copilot CLI": "copilot",
        "opencode": "opencode",
        "aider": "aider",
    ]

    /// The product key for `identity`, or `nil` (no recognised AI product → `unattributed` class).
    static func policyKey(for identity: AgentClientIdentity) -> String? {
        guard identity.kind == .agentCLI,
              AgentClientClassifier.knownAgentCLIs.contains(where: { $0.displayName == identity.displayName })
        else { return nil }
        return policyKeyByAgentCLI[identity.displayName]
    }

    /// Catalog / audit / grant display string: product key, or `unattributed`.
    static func displayKey(for identity: AgentClientIdentity) -> String {
        policyKey(for: identity) ?? "unattributed"
    }
}

/// Caller class for audit / recent-request display. Recognised AI products share `ai`;
/// everything else shares one `unattributed` class (not keyed by pid). Not part of `GrantKey`
/// as of 2026-12-07.
enum GrantCallerClass: String, Sendable, Equatable {
    case ai
    case unattributed
}

/// Grant tier in a grant key. A login never covers an elevated request: routing by key.
enum GrantTier: String, Sendable, Equatable {
    case login
    case elevation
}

/// What a grant is for (GitHub, Infisical, Kubernetes). The key string is
/// built only in `GrantKey.make`.
enum GrantSubject: Hashable, Sendable {
    /// Lowercased GitHub owner, plus the App id when the request named one.
    case github(owner: String, appID: String?)
    /// Imported Infisical identity. Tier in the key is always `login` (no elevation).
    case infisical(identityID: UUID)
    /// Imported Kubernetes cluster. Tier in the key is always `login` (no elevation).
    case kubernetes(clusterID: UUID)
    /// Imported R2 profile. Tier in the key is always `login` (no elevation).
    case r2(profileID: UUID)
    /// Imported KV source. One grant per source; tier in the key is always `login`.
    case kv(sourceID: UUID)
}

/// Which grant a request belongs to. Built by `make` and nothing else; the value is opaque, so no
/// caller can build or take apart a key by hand.
///
/// Granularity (2026-12-07): one login per subject — `github:<owner>[|app:<id>]`,
/// `infisical:<uuid lowercase>`, `kubernetes:<uuid lowercase>`, `r2:<uuid lowercase>`,
/// or `kv:<uuid lowercase>`, then `tier:`. Caller class and relay id are not in the key; they stay on the audit record,
/// recent-request row, and GrantSummary (issuing client / issuing host). Elevation still asks.
/// A different owner still asks. `host` remains a parameter so call sites compile and is ignored
/// for the string.
struct GrantKey: Hashable, Sendable {
    private let value: String
    let highRisk: Bool

    private init(value: String, highRisk: Bool) {
        self.value = value
        self.highRisk = highRisk
    }

    /// Stable encoding. Production callers use equality; tests pin the subject strings.
    var rendered: String { highRisk ? "\(value)|high-risk" : value }

    static func make(
        for identity: AgentClientIdentity,
        subject: GrantSubject,
        tier: GrantTier,
        host: String? = nil,
        highRisk: Bool = false
    ) -> GrantKey {
        // identity / host kept for call-site compatibility; neither enters the key (2026-12-07).
        _ = identity
        _ = host
        let subjectToken: String
        let tierToken: String
        switch subject {
        case .github(let owner, let appID):
            let appSuffix = appID.map { "|app:\($0)" } ?? ""
            subjectToken = "github:\(owner.lowercased())\(appSuffix)"
            tierToken = tier.rawValue
        case .infisical(let identityID):
            subjectToken = "infisical:\(identityID.uuidString.lowercased())"
            tierToken = GrantTier.login.rawValue
        case .kubernetes(let clusterID):
            subjectToken = "kubernetes:\(clusterID.uuidString.lowercased())"
            tierToken = GrantTier.login.rawValue
        case .r2(let profileID):
            subjectToken = "r2:\(profileID.uuidString.lowercased())"
            tierToken = GrantTier.login.rawValue
        case .kv(let sourceID):
            subjectToken = "kv:\(sourceID.uuidString.lowercased())"
            tierToken = GrantTier.login.rawValue
        }
        return GrantKey(value: "\(subjectToken)|tier:\(tierToken)", highRisk: highRisk)
    }

    static func makeBatchKey(for subject: GrantSubject, highRisk: Bool) -> GrantKey {
        let value: String
        switch subject {
        case .infisical(let id): value = "infisical:\(id.uuidString.lowercased())|tier:login"
        case .kubernetes(let id): value = "kubernetes:\(id.uuidString.lowercased())|tier:login"
        case .r2(let id): value = "r2:\(id.uuidString.lowercased())|tier:login"
        case .kv(let id): value = "kv:\(id.uuidString.lowercased())|tier:login"
        case .github(let owner, let appID):
            value = "github:\(owner.lowercased())\(appID.map { "|app:\($0)" } ?? "")|tier:login"
        }
        return GrantKey(value: value, highRisk: highRisk)
    }

    /// GitHub call shape. Delegates to `make(for:subject:tier:host:)`.
    static func make(
        for identity: AgentClientIdentity,
        githubOwner: String,
        appID: String? = nil,
        tier: GrantTier,
        host: String? = nil,
        highRisk: Bool = false
    ) -> GrantKey {
        make(
            for: identity,
            subject: .github(owner: githubOwner, appID: appID),
            tier: tier,
            host: host,
            highRisk: highRisk
        )
    }

    /// Always false: the relay id is not in the key, so unpairing a relay must not end the
    /// shared login (a re-paired Mac is covered until the grant expires; an unpaired Mac
    /// cannot connect).
    func belongsToHost(_ host: String) -> Bool {
        _ = host
        return false
    }

    /// Always nil: relay id left the key 2026-12-07; issuing host lives on Grant / audit / recent.
    var host: String? { nil }
}
