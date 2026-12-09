import Foundation
import Security

/// Root/admin kubeconfig import helpers: classify identity, discover agent SAs,
/// create `agents`/`gate-agent`, a namespaced RoleBinding to ClusterRole `view`, and a
/// ClusterRoleBinding for the krun workspace ceiling (namespaces, pods, secrets, services).
enum KubernetesRootImport {
    static let preferredNamespace = "agents"
    static let preferredServiceAccount = "gate-agent"
    static let roleBindingName = "gate-agent-view"
    static let viewClusterRoleName = "view"
    /// Cluster-scoped ceiling for the agent ServiceAccount. Not ClusterRole `view`.
    static let agentClusterRoleName = "gate-agent"
    static let agentClusterRoleBindingName = "gate-agent"

    /// Built-in namespaces ignored when deciding whether an agent SA already exists.
    static let systemNamespaces: Set<String> = [
        "default",
        "kube-system",
        "kube-public",
        "kube-node-lease",
    ]

    /// One-line Option B for the owner to paste (ns + SA + view RoleBinding + workspace ClusterRole).
    /// Not executed. The List is the same objects `createPreferredAgentTarget` posts; `kubectl apply`
    /// reconciles ClusterRole rules when the object already exists.
    static var kubectlCreateLine: String {
        let rulesJSON = agentClusterRoleRulesJSON()
        let list = #"{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"\#(agentClusterRoleName)"},"rules":\#(rulesJSON)},{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"\#(agentClusterRoleBindingName)"},"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":"\#(agentClusterRoleName)"},"subjects":[{"kind":"ServiceAccount","name":"\#(preferredServiceAccount)","namespace":"\#(preferredNamespace)"}]}]}"#
        return "kubectl create ns \(preferredNamespace) && kubectl -n \(preferredNamespace) create sa \(preferredServiceAccount) && kubectl -n \(preferredNamespace) create rolebinding \(roleBindingName) --clusterrole=\(viewClusterRoleName) --serviceaccount=\(preferredNamespace):\(preferredServiceAccount) && echo '\(list)' | kubectl apply -f -"
    }

    /// Compact JSON array of ``agentClusterRoleRules`` for the Option B one-liner (no spaces).
    static func agentClusterRoleRulesJSON() -> String {
        let data = try! JSONSerialization.data(withJSONObject: agentClusterRoleRules())
        return String(data: data, encoding: .utf8)!
    }

    /// Rules for ``agentClusterRoleName``: agent workspace ceiling for root import.
    /// Enough for krun-style task namespaces (create/delete ns, pods, exec/logs, services,
    /// configmaps, secrets). Namespaced `view` alone cannot grant cluster-scoped ns create or
    /// rights in other namespaces. Not cluster-admin.
    static func agentClusterRoleRules() -> [[String: Any]] {
        [
            [
                "apiGroups": [""],
                "resources": ["namespaces"],
                "verbs": ["get", "list", "watch", "create", "delete", "patch", "update"],
            ],
            [
                "apiGroups": [""],
                "resources": ["pods", "pods/log"],
                "verbs": ["get", "list", "watch", "create", "delete", "patch", "update"],
            ],
            [
                "apiGroups": [""],
                "resources": ["pods/exec"],
                "verbs": ["create"],
            ],
            [
                "apiGroups": [""],
                "resources": ["services", "configmaps", "secrets"],
                "verbs": ["get", "list", "watch", "create", "delete", "patch", "update"],
            ],
            [
                "apiGroups": [""],
                "resources": ["events"],
                "verbs": ["get", "list", "watch"],
            ],
        ]
    }

    /// Display-only classification. Bearer (any non-cert) is not the root sheet yet.
    enum IdentityKind: Equatable, Sendable {
        /// Client certificate master — root create / pick flow.
        case rootAdmin(display: String)
        /// Bearer or `system:serviceaccount:…` — issued-SA sheet is later work.
        case issuedServiceAccount(display: String)
    }

    /// Live discovery result for the root sheet (unsaved master).
    struct Discovery: Equatable, Sendable {
        /// All namespace names from the API.
        var namespaces: [String]
        /// ServiceAccounts keyed by namespace (system namespaces may be empty or omitted).
        var serviceAccountsByNamespace: [String: [String]]
        /// True when at least one SA exists outside ``systemNamespaces``.
        var hasAgentServiceAccount: Bool

        /// Namespaces that have at least one SA, for the picker (includes system if they have SAs
        /// the owner might pick — but the ready UI prefers non-system when present).
        var selectableNamespaces: [String] {
            let withSA = serviceAccountsByNamespace
                .filter { !$0.value.isEmpty }
                .map(\.key)
                .sorted()
            if hasAgentServiceAccount {
                return withSA.filter { !systemNamespaces.contains($0) }
            }
            return withSA
        }

        static func empty() -> Discovery {
            Discovery(namespaces: [], serviceAccountsByNamespace: [:], hasAgentServiceAccount: false)
        }
    }

    static func classify(_ user: KubernetesKubeconfigImport.UserMaterial) -> IdentityKind {
        switch user {
        case .clientCertificate(let certificatePEM, _):
            let cn = certificateCommonName(certificatePEM) ?? "client-cert"
            return .rootAdmin(display: "client-cert (\(cn))")
        case .bearer:
            return .issuedServiceAccount(display: "bearer token")
        }
    }

    /// Subject summary / CN for display. Never returns PEM.
    static func certificateCommonName(_ pem: Data) -> String? {
        guard let der = try? KubernetesCertificatePEM.ders(in: pem, allowMany: false).first,
              let cert = SecCertificateCreateWithData(nil, der as CFData),
              let summary = SecCertificateCopySubjectSummary(cert) as String?,
              !summary.isEmpty
        else { return nil }
        return summary
    }

    /// Placeholder ns/SA so a discovery credential satisfies `dnsLabel` before the real target
    /// is chosen. Not stored; TokenRequest verify uses the selected names instead.
    static func discoveryCredential(
        from parsed: KubernetesKubeconfigImport,
        alias: String
    ) throws -> KubernetesCredential {
        let master: KubernetesCredential.Master
        switch parsed.user {
        case .clientCertificate(let certificatePEM, let keyPEM):
            master = .clientCertificate(certificatePEM: certificatePEM, keyPEM: keyPEM)
        case .bearer(let token):
            master = .bearer(token)
        }
        return try KubernetesCredential(
            server: parsed.server,
            caPEM: parsed.caPEM,
            namespace: preferredNamespace,
            serviceAccount: preferredServiceAccount,
            alias: alias,
            master: master
        )
    }

    /// Lists namespaces, then SAs in each non-system namespace (and in preferred when present).
    static func discover(
        _ credential: KubernetesCredential,
        client: KubernetesAPIClient
    ) async throws -> Discovery {
        let namespaces = try await client.listNamespaces(credential)
        var byNS: [String: [String]] = [:]
        var hasAgent = false
        for ns in namespaces {
            if systemNamespaces.contains(ns), ns != preferredNamespace {
                continue
            }
            let sas = try await client.listServiceAccounts(credential, namespace: ns)
            if !sas.isEmpty {
                byNS[ns] = sas.sorted()
                if !systemNamespaces.contains(ns) {
                    hasAgent = true
                }
            }
        }
        return Discovery(
            namespaces: namespaces.sorted(),
            serviceAccountsByNamespace: byNS,
            hasAgentServiceAccount: hasAgent
        )
    }

    /// Creates `agents`, `gate-agent`, RoleBinding `gate-agent-view` → ClusterRole `view`,
    /// and ClusterRole/ClusterRoleBinding `gate-agent` (krun workspace ceiling).
    /// A 409 AlreadyExists is ignored for ns/SA/bindings so a partial prior create can finish.
    /// ClusterRole 409 reconciles rules via GET + PUT (narrow ceilings must widen).
    static func createPreferredAgentTarget(
        _ credential: KubernetesCredential,
        client: KubernetesAPIClient
    ) async throws {
        try await ignoreAlreadyExists {
            try await client.createNamespace(credential, name: preferredNamespace)
        }
        try await ignoreAlreadyExists {
            try await client.createServiceAccount(
                credential,
                namespace: preferredNamespace,
                name: preferredServiceAccount
            )
        }
        try await ignoreAlreadyExists {
            try await client.createRoleBinding(
                credential,
                namespace: preferredNamespace,
                name: roleBindingName,
                serviceAccount: preferredServiceAccount,
                clusterRole: viewClusterRoleName
            )
        }
        try await createOrReplaceAgentClusterRole(credential, client: client)
        try await ignoreAlreadyExists {
            try await client.createClusterRoleBinding(
                credential,
                name: agentClusterRoleBindingName,
                namespace: preferredNamespace,
                serviceAccount: preferredServiceAccount,
                clusterRole: agentClusterRoleName
            )
        }
    }

    /// POST ClusterRole; on 409, PUT current ``agentClusterRoleRules`` with the live resourceVersion.
    static func createOrReplaceAgentClusterRole(
        _ credential: KubernetesCredential,
        client: KubernetesAPIClient
    ) async throws {
        let rules = agentClusterRoleRules()
        do {
            try await client.createClusterRole(
                credential,
                name: agentClusterRoleName,
                rules: rules
            )
        } catch let error as KubernetesProviderError {
            guard case .upstream(let status, _) = error, status == 409 else { throw error }
            let rv = try await client.clusterRoleResourceVersion(
                credential,
                name: agentClusterRoleName
            )
            try await client.replaceClusterRole(
                credential,
                name: agentClusterRoleName,
                resourceVersion: rv,
                rules: rules
            )
        }
    }

    private static func ignoreAlreadyExists(_ body: () async throws -> Void) async throws {
        do {
            try await body()
        } catch let error as KubernetesProviderError {
            if case .upstream(let status, _) = error, status == 409 {
                return
            }
            throw error
        }
    }

    /// Default picker selection when discovery has the preferred SA.
    static func defaultSelection(in discovery: Discovery) -> (namespace: String, serviceAccount: String)? {
        if let sas = discovery.serviceAccountsByNamespace[preferredNamespace],
           sas.contains(preferredServiceAccount)
        {
            return (preferredNamespace, preferredServiceAccount)
        }
        let ns = discovery.selectableNamespaces.first
        guard let ns,
              let sa = discovery.serviceAccountsByNamespace[ns]?.first
        else { return nil }
        return (ns, sa)
    }

    /// Root sheet probes the cluster; issued-SA does not create or list for this form.
    static func shouldProbeCluster(for identity: IdentityKind) -> Bool {
        if case .rootAdmin = identity { return true }
        return false
    }

    /// Seal & Import only after a successful TokenRequest on a root identity with dns labels.
    static func canSubmit(
        identity: IdentityKind?,
        namespace: String,
        serviceAccount: String,
        verifySucceeded: Bool
    ) -> Bool {
        guard case .rootAdmin = identity else { return false }
        guard verifySucceeded else { return false }
        let ns = namespace.trimmingCharacters(in: .whitespacesAndNewlines)
        let sa = serviceAccount.trimmingCharacters(in: .whitespacesAndNewlines)
        guard (try? KubernetesCredential.dnsLabel(ns)) != nil,
              (try? KubernetesCredential.dnsLabel(sa)) != nil
        else { return false }
        return true
    }

    /// Create path is only for root/admin client-cert configs.
    static func shouldAttemptCreate(for identity: IdentityKind?) -> Bool {
        guard case .rootAdmin = identity else { return false }
        return true
    }
}
