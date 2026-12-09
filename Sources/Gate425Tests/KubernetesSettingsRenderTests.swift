import AppKit
import SwiftUI
import Testing
@testable import Gate425

/// PNG renders for Settings › Kubernetes. Light theme only.
/// Files under NSTemporaryDirectory (never under ~/git).
@MainActor
struct KubernetesSettingsRenderTests {
    @Test func rendersTwoClustersAndEmptyStateLight() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-kubernetes-settings-185", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let now = Date(timeIntervalSince1970: 1_796_083_200) // 2026-12-01 00:00:00 UTC
        let idA = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!
        let idB = UUID(uuidString: "BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF")!
        let clusters = [
            KubernetesClusterRecord(
                id: idA,
                alias: "agents",
                serverHost: "k8s.example:6443",
                namespace: "agents",
                serviceAccount: "gate",
                keychainAccount: KubernetesClusterRecord.keychainAccount(for: idA),
                importedAt: now.addingTimeInterval(-86400 * 3)
            ),
            KubernetesClusterRecord(
                id: idB,
                alias: "prod",
                serverHost: "prod.example:8443",
                namespace: "ci",
                serviceAccount: "runner",
                keychainAccount: KubernetesClusterRecord.keychainAccount(for: idB),
                importedAt: now.addingTimeInterval(-3600)
            ),
        ]

        let listView = KubernetesSettingsContent(
            clusters: clusters,
            statusMessage: nil,
            statusIsError: false,
            scrolls: false,
            onAdd: {},
            onReplace: { _ in },
            onRename: { _ in },
            onRemove: { _ in }
        )
        .frame(width: Theme.Layout.settingsWindowMinWidth)

        let emptyView = KubernetesSettingsContent(
            clusters: [],
            statusMessage: nil,
            statusIsError: false,
            scrolls: false,
            onAdd: {},
            onReplace: { _ in },
            onRename: { _ in },
            onRemove: { _ in }
        )
        .frame(width: Theme.Layout.settingsWindowMinWidth)

        let cases: [(name: String, view: AnyView)] = [
            ("kubernetes-two-clusters", AnyView(listView)),
            ("kubernetes-empty", AnyView(emptyView)),
        ]

        var written: [String] = []
        for item in cases {
            let wrapped = item.view
                .environment(\.colorScheme, .light)
                .background(Theme.Colors.surface)
            let renderer = ImageRenderer(content: wrapped)
            renderer.scale = 2
            let image = renderer.nsImage
            #expect(image != nil)
            let nsImage = try #require(image)
            let tiff = try #require(nsImage.tiffRepresentation)
            let rep = try #require(NSBitmapImageRep(data: tiff))
            let png = try #require(rep.representation(using: .png, properties: [:]))
            let url = dir.appendingPathComponent("\(item.name).png")
            try png.write(to: url)
            written.append(url.path)
        }
        for path in written {
            #expect(FileManager.default.fileExists(atPath: path))
            print("gate425-kubernetes-settings-185 png: \(path)")
        }
        // PNG: two rows (agents @ k8s.example:6443 agents/gate; prod @ prod.example:8443 ci/runner) with Replace/Remove; empty card says no clusters yet.
    }

    @Test func rendersImportSheetFreshBannerAndReadyPickersLight() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-kubernetes-import-sheet-258", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        #expect(KubernetesSettingsFormatting.agentTokenTargetTitle == "3. Token for Agent")
        #expect(KubernetesRootImport.kubectlCreateLine.contains("gate-agent-view"))
        #expect(!KubernetesRootImport.canSubmit(
            identity: .rootAdmin(display: "client-cert (x)"),
            namespace: "agents",
            serviceAccount: "gate-agent",
            verifySucceeded: false
        ))

        let inventedBanner = KubernetesSettingsFormatting.freshClusterBanner(
            systemNamespacesListed: Array(KubernetesRootImport.systemNamespaces).sorted().joined(separator: ", ")
        )
        #expect(inventedBanner.contains("default"))
        #expect(inventedBanner.contains("kube-node-lease"))

        let fresh = ImportKubernetesClusterSheetContent(
            title: String(localized: "Add Kubernetes Cluster"),
            kubeconfigStatusLine: "kubeconfig loaded · 1 contexts · prod-eu-1-admin.kubeconfig",
            parsedServer: "https://k8s.example:6443",
            parsedIdentity: "client-cert (cluster-admin)",
            identityModePill: "Admin / Root",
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
            title: String(localized: "Add Kubernetes Cluster"),
            kubeconfigStatusLine: "kubeconfig loaded · 1 contexts · prod-eu-1-admin.kubeconfig",
            parsedServer: "https://k8s.example:6443",
            parsedIdentity: "client-cert (cluster-admin)",
            identityModePill: "Admin / Root",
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
            title: String(localized: "Add Kubernetes Cluster"),
            kubeconfigStatusLine: "kubeconfig loaded · 1 contexts · prod-eu-1-admin.kubeconfig",
            parsedServer: "https://k8s.example:6443",
            parsedIdentity: "client-cert (cluster-admin)",
            identityModePill: "Admin / Root",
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

        let cases: [(name: String, view: AnyView)] = [
            ("kubernetes-import-sheet-fresh", AnyView(fresh)),
            ("kubernetes-import-sheet-list-failed", AnyView(listFailed)),
            ("kubernetes-import-sheet-ready", AnyView(ready)),
        ]
        var written: [String] = []
        for item in cases {
            let wrapped = item.view
                .environment(\.colorScheme, .light)
                .background(Theme.Colors.surface)
            let renderer = ImageRenderer(content: wrapped)
            renderer.scale = 2
            let image = renderer.nsImage
            #expect(image != nil)
            let nsImage = try #require(image)
            let tiff = try #require(nsImage.tiffRepresentation)
            let rep = try #require(NSBitmapImageRep(data: tiff))
            let png = try #require(rep.representation(using: .png, properties: [:]))
            let url = dir.appendingPathComponent("\(item.name).png")
            try png.write(to: url)
            written.append(url.path)
        }
        for path in written {
            #expect(FileManager.default.fileExists(atPath: path))
            print("gate425-kubernetes-import-sheet-258 png: \(path)")
        }
        // PNG fresh: Create agents/gate-agent + Seal & Import visible; yellow banner with listed namespaces.
        // PNG list-failed: Create + Seal & Import visible; error "Namespace list was cancelled."; no invented four-name banner.
        // PNG ready: verified agents/gate-agent line, Seal & Import enabled (canSubmit true).
        _ = inventedBanner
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
