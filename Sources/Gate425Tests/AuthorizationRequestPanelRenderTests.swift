import AppKit
import SwiftUI
import Testing
@testable import Gate425

/// Renders ``AuthorizationRequestPanel`` in several states; PNGs go under NSTemporaryDirectory
/// (not committed). Asserts each ImageRenderer output is non-nil. Login sheet writes under
/// `NSTemporaryDirectory()/gate425-approval-panel/`; elevated 7b under
/// `NSTemporaryDirectory()/gate425-7b-approval-broad/`. Absolute paths are printed in the test log.
/// Light theme only.
@MainActor
struct AuthorizationRequestPanelRenderTests {
    private var sampleAvatar: Data? {
        ImageRenderer(content: Image(systemName: "bolt.shield.fill")
            .font(Theme.Typography.headlineMD)
            .foregroundStyle(Theme.Colors.onPrimary)
            .frame(width: Theme.Layout.githubAppAvatarSide, height: Theme.Layout.githubAppAvatarSide)
            .background(Theme.Colors.primary))
            .nsImage?.tiffRepresentation
    }

    @Test func rendersLoginSheetLightStates() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-approval-panel", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let started = Date()
        let sample = PendingAuthorizationSummary(
            request: AuthorizationRequest(
                id: UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!,
                clientProduct: "claude",
                clientName: "Claude Code",
                processChain: "/Users/owner/.local/share/claude/versions/*/claude",
                agentPID: 4242,
                owner: "globex-org",
                repositories: ["infra-tf"],
                permissions: [
                    "contents": "write",
                    "pull_requests": "write",
                ],
                ttlHours: 4,
                unverifiedReason: "Open PR for Terraform IAM module refactor"
            ),
            startedAt: started,
            deadline: started.addingTimeInterval(180),
            waiters: 1
        )

        let cases: [(
            name: String,
            code: String?,
            showsHeader: Bool,
            biometry: Bool,
            verifying: Bool
        )] = [
            ("light-touchid-paused", nil, true, true, false),
            ("light-touchid-verifying", nil, true, true, true),
            ("light-iphone", "749 208", true, false, false),
            ("light-iphone-with-touchid", "749 208", true, true, false),
            ("light-main-no-header", nil, false, true, false),
        ]

        var written: [String] = []
        for item in cases {
            let view = AuthorizationRequestPanel(
                item: sample,
                bindingCode: item.code,
                showsHeader: item.showsHeader,
                biometryAvailable: item.biometry,
                isVerifying: item.verifying,
                onAllow: {},
                onDeny: {}
            )
            .environment(\.colorScheme, .light)
            .frame(width: Theme.Layout.approvalWindowIdealWidth)
            .padding(Theme.Spacing.pageMargin)
            .background(Theme.Colors.surfaceDim)

            let renderer = ImageRenderer(content: view)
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
            print("gate425-approval-panel png: \(path)")
        }
    }

    /// Four request shapes for the Stitch 7 top: 1 repo + 1 perm, 1 repo + 5 perms,
    /// owner-wide, 3 repos. PNGs under NSTemporaryDirectory()/gate425-approval-panel-asks-for/.
    @Test func rendersLoginSheetAsksForCasesLight() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-approval-panel-asks-for", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let started = Date()
        let cases: [(name: String, repos: [String], permissions: [String: String])] = [
            (
                "light-asks-1repo-1perm",
                ["gate425"],
                ["contents": "read"]
            ),
            (
                "light-asks-1repo-5perms",
                ["gate425"],
                [
                    "contents": "write",
                    "issues": "write",
                    "metadata": "read",
                    "pull_requests": "write",
                    "workflows": "read",
                ]
            ),
            (
                "light-asks-owner-wide",
                ["*"],
                ["contents": "read"]
            ),
            (
                "light-asks-3repos",
                ["repo-a", "repo-b", "repo-c"],
                ["contents": "write", "pull_requests": "write"]
            ),
        ]

        var written: [String] = []
        for item in cases {
            let sample = PendingAuthorizationSummary(
                request: AuthorizationRequest(
                    id: UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!,
                    clientProduct: "claude",
                    clientName: "Claude Code",
                    processChain: "/Users/owner/.local/bin/claude",
                    agentPID: 4242,
                    owner: "acme",
                    repositories: item.repos,
                    permissions: item.permissions,
                    ttlHours: 4,
                    unverifiedReason: "asks-for layout fixture",
                    appID: "6040886",
                    appAlias: "acme-build-app"
                ),
                startedAt: started,
                deadline: started.addingTimeInterval(180),
                waiters: 1
            )
            let view = AuthorizationRequestPanel(
                item: sample,
                bindingCode: nil,
                showsHeader: true,
                githubAppAvatar: sampleAvatar,
                biometryAvailable: true,
                isVerifying: false,
                onAllow: {},
                onDeny: {}
            )
            .environment(\.colorScheme, .light)
            .frame(width: Theme.Layout.approvalWindowIdealWidth)
            .padding(Theme.Spacing.pageMargin)
            .background(Theme.Colors.surfaceDim)

            let renderer = ImageRenderer(content: view)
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
            print("gate425-approval-panel-asks-for png: \(path)")
        }
    }

    /// GitHub login with empty request permissions: PERMISSIONS shows the "default permissions" chip.
    @Test func rendersLoginSheetEmptyPermissionsLight() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-approval-panel-default-perms", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let started = Date()
        let sample = PendingAuthorizationSummary(
            request: AuthorizationRequest(
                id: UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!,
                clientProduct: "claude",
                clientName: "Claude Code",
                processChain: "/Users/owner/.local/bin/claude",
                agentPID: 4242,
                owner: "globex-org",
                repositories: ["infra-tf"],
                permissions: [:],
                ttlHours: 4,
                unverifiedReason: "Login with policy default permissions"
            ),
            startedAt: started,
            deadline: started.addingTimeInterval(180),
            waiters: 1
        )

        let view = AuthorizationRequestPanel(
            item: sample,
            bindingCode: nil,
            showsHeader: true,
            biometryAvailable: true,
            isVerifying: false,
            onAllow: {},
            onDeny: {}
        )
        .environment(\.colorScheme, .light)
        .frame(width: Theme.Layout.approvalWindowIdealWidth)
        .padding(Theme.Spacing.pageMargin)
        .background(Theme.Colors.surfaceDim)

        let renderer = ImageRenderer(content: view)
        renderer.scale = 2
        let image = renderer.nsImage
        #expect(image != nil)
        let nsImage = try #require(image)
        let tiff = try #require(nsImage.tiffRepresentation)
        let rep = try #require(NSBitmapImageRep(data: tiff))
        let png = try #require(rep.representation(using: .png, properties: [:]))
        let url = dir.appendingPathComponent("light-default-permissions.png")
        try png.write(to: url)
        #expect(FileManager.default.fileExists(atPath: url.path))
        print("gate425-approval-panel-default-perms png: \(url.path)")
    }

    /// Infisical login sheet: request asks for an access token; approving shows
    /// covers / host / valid for. Light only.
    @Test func rendersInfisicalLoginSheetLight() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-approval-panel-infisical", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let identityID = UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000001")!
        let started = Date()
        let sample = PendingAuthorizationSummary(
            request: AuthorizationRequest(
                id: UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000002")!,
                clientProduct: "claude",
                clientName: "Claude Code",
                processChain: "/Users/owner/.local/bin/claude",
                agentPID: 4242,
                owner: "prod-ci",
                repositories: [],
                permissions: [:],
                ttlHours: 4,
                unverifiedReason: "Fetch staging environment secrets for integration test run",
                subject: .infisical(identityID: identityID),
                infisicalAlias: "prod-ci",
                infisicalDisplayHost: "https://app.infisical.com"
            ),
            startedAt: started,
            deadline: started.addingTimeInterval(180),
            waiters: 1
        )

        let cases: [(name: String, verifying: Bool)] = [
            ("light-infisical-paused", false),
            ("light-infisical-verifying", true),
        ]

        var written: [String] = []
        for item in cases {
            let view = AuthorizationRequestPanel(
                item: sample,
                bindingCode: nil,
                showsHeader: true,
                biometryAvailable: true,
                isVerifying: item.verifying,
                onAllow: {},
                onDeny: {}
            )
            .environment(\.colorScheme, .light)
            .frame(width: Theme.Layout.approvalWindowIdealWidth)
            .padding(Theme.Spacing.pageMargin)
            .background(Theme.Colors.surfaceDim)

            let renderer = ImageRenderer(content: view)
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
            print("gate425-approval-panel-infisical png: \(path)")
        }
    }

    @Test func rendersBroadGrantSheetLightIntoTemp() throws {
        // Not under the repo: the hosted test process blocks forever in mkdirat/open(O_CREAT) on
        // paths under the home git tree (a separate external volume); keep hosted-test output in temp.
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-7b-approval-broad", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let started = Date()
        let sample = PendingAuthorizationSummary(
            request: AuthorizationRequest(
                id: UUID(uuidString: "BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF")!,
                clientProduct: "claude",
                clientName: "Claude Code",
                processChain: "launchd → zsh → node (claude) → gate425 mcp",
                agentPID: 4242,
                owner: "globex-org",
                repositories: ["*"],
                permissions: [
                    "contents": "write",
                    "pull_requests": "write",
                    "issues": "write",
                    "workflows": "write",
                ],
                ttlHours: 1,
                unverifiedReason: "Update CI workflow and open pull request across service repositories",
                appID: "948210",
                appAlias: "globex-ci-broker",
                broadReasons: [
                    .allRepositories,
                    .elevatedPermission(name: "workflows", level: "write"),
                ]
            ),
            startedAt: started,
            deadline: started.addingTimeInterval(180),
            waiters: 1
        )

        let cases: [(name: String, understood: Bool)] = [
            ("7b-light", false),
            ("7b-light-confirmed", true),
        ]

        var written: [String] = []
        for item in cases {
            let view = AuthorizationRequestPanel(
                item: sample,
                bindingCode: nil,
                showsHeader: true,
                githubAppAvatar: sampleAvatar,
                biometryAvailable: true,
                isVerifying: false,
                initiallyUnderstood: item.understood,
                onAllow: {},
                onDeny: {}
            )
            .environment(\.colorScheme, .light)
            .frame(width: Theme.Layout.approvalWindowIdealWidth)
            .padding(Theme.Spacing.pageMargin)
            .background(Theme.Colors.surfaceDim)

            let renderer = ImageRenderer(content: view)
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
            print("gate425-7b-approval-broad png: \(path)")
        }
    }

    /// Relayed login sheet: header "Log in to <owner>" + "from <relay>" subtitle.
    @Test func rendersRelayedLoginSheetLight() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-approval-panel-relayed", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let started = Date()
        let cases: [(name: String, relay: String)] = [
            ("light-relayed-login", "gate425 on mini"),
            (
                "light-relayed-login-long-name",
                "gate425 on very-long-mac-mini-hostname-that-must-truncate"
            ),
        ]

        var written: [String] = []
        for item in cases {
            let sample = PendingAuthorizationSummary(
                request: AuthorizationRequest(
                    id: UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!,
                    clientProduct: "claude",
                    clientName: "Claude Code",
                    processChain: "/opt/homebrew/bin/claude",
                    agentPID: 4242,
                    owner: "globex-org",
                    repositories: ["infra-tf"],
                    permissions: [
                        "contents": "write",
                        "pull_requests": "write",
                    ],
                    ttlHours: 4,
                    unverifiedReason: "Open PR from the mini",
                    relayHost: item.relay
                ),
                startedAt: started,
                deadline: started.addingTimeInterval(180),
                waiters: 1
            )

            let view = AuthorizationRequestPanel(
                item: sample,
                bindingCode: nil,
                showsHeader: true,
                biometryAvailable: true,
                isVerifying: false,
                onAllow: {},
                onDeny: {}
            )
            .environment(\.colorScheme, .light)
            .frame(width: Theme.Layout.approvalWindowIdealWidth)
            .padding(Theme.Spacing.pageMargin)
            .background(Theme.Colors.surfaceDim)

            let renderer = ImageRenderer(content: view)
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
            print("gate425-approval-panel-relayed png: \(path)")
        }
    }

    /// Relayed 7b header: "Elevated access requested from <relayHost>". Light only.
    @Test func rendersRelayedBroadGrantSheetLight() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-7b-approval-relayed", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let started = Date()
        let sample = PendingAuthorizationSummary(
            request: AuthorizationRequest(
                id: UUID(uuidString: "BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF")!,
                clientProduct: "claude",
                clientName: "Claude Code",
                processChain: "launchd → zsh → node (claude) → gate425 mcp",
                agentPID: 4242,
                owner: "globex-org",
                repositories: ["*"],
                permissions: [
                    "contents": "write",
                    "workflows": "write",
                ],
                ttlHours: 1,
                unverifiedReason: "Update CI from the mini",
                appID: "948210",
                appAlias: "globex-ci-broker",
                broadReasons: [
                    .allRepositories,
                    .elevatedPermission(name: "workflows", level: "write"),
                ],
                relayHost: "gate425 on mini"
            ),
            startedAt: started,
            deadline: started.addingTimeInterval(180),
            waiters: 1
        )

        let view = AuthorizationRequestPanel(
            item: sample,
            bindingCode: nil,
            showsHeader: true,
            biometryAvailable: true,
            isVerifying: false,
            initiallyUnderstood: false,
            onAllow: {},
            onDeny: {}
        )
        .environment(\.colorScheme, .light)
        .frame(width: Theme.Layout.approvalWindowIdealWidth)
        .padding(Theme.Spacing.pageMargin)
        .background(Theme.Colors.surfaceDim)

        let renderer = ImageRenderer(content: view)
        renderer.scale = 2
        let image = renderer.nsImage
        #expect(image != nil)
        let nsImage = try #require(image)
        let tiff = try #require(nsImage.tiffRepresentation)
        let rep = try #require(NSBitmapImageRep(data: tiff))
        let png = try #require(rep.representation(using: .png, properties: [:]))
        let url = dir.appendingPathComponent("7b-light-relayed.png")
        try png.write(to: url)
        #expect(FileManager.default.fileExists(atPath: url.path))
        print("gate425-7b-approval-relayed png: \(url.path)")
    }
}
