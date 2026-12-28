import AppKit
import SwiftUI
import Testing
@testable import Gate425

/// PNG renders for Settings › Kubernetes. Light theme only.
/// Files under NSTemporaryDirectory (never under ~/git).
@MainActor
struct KubernetesSettingsRenderTests {
    @Test func rendersImportSheetFreshBannerAndReadyPickersLight() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-kubernetes-import-sheet-258", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        #expect(KubernetesRootImport.kubectlCreateLine.contains("gate-agent-view"))
        #expect(!KubernetesRootImport.canSubmit(
            identity: .rootAdmin(display: "client-cert (x)"),
            namespace: "agents",
            serviceAccount: "gate-agent",
            verifySucceeded: false
        ))

        let fresh = ImportKubernetesClusterSheetContent(
            title: String(localized: "Add Source"),
            kubeconfigStatusLine: "kubeconfig loaded · 1 contexts · prod-eu-1-admin.kubeconfig",
            parsedServer: "https://k8s.example:6443",
            identityModePill: "Admin / Root",
            parsedIdentity: "client-cert (cluster-admin)",
            contextNames: ["prod-eu-1"],
            selectedContext: .constant("prod-eu-1"),
            onChooseFile: {},
            onPaste: {},
            tokenTarget: .fresh(systemNamespaces: ["default", "kube-system"]),
            namespace: .constant(""),
            serviceAccount: .constant(""),
            onNamespaceChange: { _ in },
            onServiceAccountChange: { _ in },
            onCreatePreferredAgent: {},
            onCopyKubectlLine: {},
            isCreatingAgent: false,
            alias: .constant("prod-eu-1"),
            parseError: nil,
            errorMessage: nil,
            isImporting: false,
            canSubmit: false,
            onCancel: {},
            onImport: {},
            scrolls: false
        )
        .frame(width: Theme.Layout.settingsImportSheetMinWidth)

        let listFailed = ImportKubernetesClusterSheetContent(
            title: String(localized: "Add Source"),
            kubeconfigStatusLine: "kubeconfig loaded · 1 contexts · prod-eu-1-admin.kubeconfig",
            parsedServer: "https://k8s.example:6443",
            identityModePill: "Admin / Root",
            parsedIdentity: "client-cert (cluster-admin)",
            contextNames: ["prod-eu-1"],
            selectedContext: .constant("prod-eu-1"),
            onChooseFile: {},
            onPaste: {},
            tokenTarget: .createAvailable,
            namespace: .constant(""),
            serviceAccount: .constant(""),
            onNamespaceChange: { _ in },
            onServiceAccountChange: { _ in },
            onCreatePreferredAgent: {},
            onCopyKubectlLine: {},
            isCreatingAgent: false,
            alias: .constant("prod-eu-1"),
            parseError: nil,
            errorMessage: KubernetesSettingsFormatting.listCancelledSentence,
            isImporting: false,
            canSubmit: false,
            onCancel: {},
            onImport: {},
            scrolls: false
        )
        .frame(width: Theme.Layout.settingsImportSheetMinWidth)

        let ready = ImportKubernetesClusterSheetContent(
            title: String(localized: "Add Source"),
            kubeconfigStatusLine: "kubeconfig loaded · 1 contexts · prod-eu-1-admin.kubeconfig",
            parsedServer: "https://k8s.example:6443",
            identityModePill: "Admin / Root",
            parsedIdentity: "client-cert (cluster-admin)",
            contextNames: ["prod-eu-1"],
            selectedContext: .constant("prod-eu-1"),
            onChooseFile: {},
            onPaste: {},
            tokenTarget: .ready(
                namespaces: ["agents", "default"],
                serviceAccounts: ["gate-agent"],
                verifiedLine: KubernetesSettingsFormatting.verifiedTokenRequestLine(
                    namespace: "agents",
                    serviceAccount: "gate-agent"
                )
            ),
            namespace: .constant("agents"),
            serviceAccount: .constant("gate-agent"),
            onNamespaceChange: { _ in },
            onServiceAccountChange: { _ in },
            onCreatePreferredAgent: {},
            onCopyKubectlLine: {},
            isCreatingAgent: false,
            alias: .constant("prod-eu-1"),
            parseError: nil,
            errorMessage: nil,
            isImporting: false,
            canSubmit: true,
            onCancel: {},
            onImport: {},
            scrolls: false
        )
        .frame(width: Theme.Layout.settingsImportSheetMinWidth)

        // Fresh / list-failed both keep Create; only fresh uses the system-namespace banner copy.
        #expect(
            KubernetesRootTokenTargetUI.rootAdminWithoutAgent(
                discoverySucceeded: true,
                discovery: KubernetesRootImport.Discovery(
                    namespaces: ["default", "kube-system"],
                    serviceAccountsByNamespace: [:],
                    hasAgentServiceAccount: false
                )
            ) == .fresh(systemNamespaces: ["default", "kube-system"])
        )
        #expect(
            KubernetesRootTokenTargetUI.rootAdminWithoutAgent(
                discoverySucceeded: false,
                discovery: .empty()
            ) == .createAvailable
        )
        #expect(
            KubernetesRootTokenTargetUI.rootAdminWithoutAgent(
                discoverySucceeded: true,
                discovery: .empty()
            ) == .fresh(systemNamespaces: [])
        )

        let empty = ImportKubernetesClusterSheetContent(
            title: "Add Source",
            kubeconfigStatusLine: nil,
            parsedServer: nil,
            identityModePill: nil,
            parsedIdentity: nil,
            contextNames: [],
            selectedContext: .constant(""),
            onChooseFile: {},
            onPaste: {},
            tokenTarget: .idle,
            namespace: .constant(""),
            serviceAccount: .constant(""),
            onNamespaceChange: { _ in },
            onServiceAccountChange: { _ in },
            onCreatePreferredAgent: {},
            onCopyKubectlLine: {},
            isCreatingAgent: false,
            alias: .constant(""),
            parseError: nil,
            errorMessage: nil,
            isImporting: false,
            canSubmit: false,
            onCancel: {},
            onImport: {},
            scrolls: false
        )
        .frame(width: Theme.Layout.settingsSheetWidth)
        .environment(\.settingsSourceImportContext, SettingsSourceImportContext(
            kind: .constant(.kubernetes), label: .constant(nil), labelOptions: []
        ))

        let cases: [(name: String, view: AnyView)] = [
            ("kubernetes-import-sheet-empty", AnyView(empty)),
            ("kubernetes-import-sheet-fresh", AnyView(fresh)),
            ("kubernetes-import-sheet-list-failed", AnyView(listFailed)),
            ("kubernetes-import-sheet-ready", AnyView(ready)),
        ]
        for item in cases {
            let url = dir.appendingPathComponent("\(item.name).png")
            try SettingsRender.write(item.view, scheme: .light, to: url)
            print("gate425-kubernetes-import-sheet-258 png: \(url.path)")
        }
        // PNG fresh: Create agents/gate-agent + Seal & Import visible; yellow banner with listed namespaces.
        // PNG list-failed: Create + Seal & Import visible; error "Namespace list was cancelled."; no invented four-name banner.
        // PNG ready: verified agents/gate-agent line, Seal & Import enabled (canSubmit true).
    }

    @Test func listCancellationIsNotTokenRequestCancelledSentence() {
        let cancelled = URLError(.cancelled)
        #expect(KubernetesSettingsFormatting.isListCancellation(cancelled))
        #expect(KubernetesSettingsFormatting.isListCancellation(CancellationError()))
        #expect(!KubernetesSettingsFormatting.isListCancellation(URLError(.timedOut)))

        #expect(
            KubernetesSettingsFormatting.listErrorSentence(cancelled)
                == "Namespace list was cancelled."
        )
        #expect(
            KubernetesSettingsFormatting.listErrorSentence(CancellationError())
                == "Namespace list was cancelled."
        )
        #expect(
            KubernetesSettingsFormatting.errorSentence(cancelled)
                == "TokenRequest verify was cancelled."
        )
        // List failure must not flip UI into invented fresh banner.
        #expect(
            KubernetesRootTokenTargetUI.rootAdminWithoutAgent(
                discoverySucceeded: false,
                discovery: .empty()
            ) != .fresh(systemNamespaces: Array(KubernetesRootImport.systemNamespaces).sorted())
        )
        #expect(
            KubernetesRootTokenTargetUI.rootAdminWithoutAgent(
                discoverySucceeded: false,
                discovery: .empty()
            ) == .createAvailable
        )
    }

    @Test func kubeconfigDraftDisplaySnapshotExposesNoRawText() {
        let listing = """
        apiVersion: v1
        kind: Config
        current-context: agents
        contexts:
        - name: agents
          context:
            cluster: c
            user: u
        clusters:
        - name: c
          cluster:
            server: https://k8s.example:6443
            certificate-authority-data: \(Data(KubernetesFixtures.caPEM.utf8).base64EncodedString())
        users:
        - name: u
          user:
            token: master-token-must-not-leak
        """
        var draft = KubernetesKubeconfigDraft()
        draft.load(listing, origin: .file(name: "prod.conf"))
        let snap = draft.displaySnapshot
        #expect(snap.isLoaded)
        #expect(snap.statusLine == "kubeconfig loaded · 1 contexts · prod.conf")
        #expect(snap.statusLine?.contains("master-token") != true)
        #expect(snap.statusLine?.contains("BEGIN") != true)
        let described = String(describing: snap)
        #expect(!described.contains("master-token-must-not-leak"))
        #expect(!described.contains("BEGIN"))
        for child in Mirror(reflecting: snap).children {
            if let value = child.value as? String {
                #expect(!value.contains("master-token-must-not-leak"))
                #expect(!value.contains("BEGIN CERTIFICATE"))
            }
            if let values = child.value as? [String] {
                for value in values {
                    #expect(!value.contains("master-token-must-not-leak"))
                }
            }
        }
    }
}
