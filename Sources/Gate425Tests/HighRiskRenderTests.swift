import AppKit
import SwiftUI
import Testing
@testable import Gate425

/// The high-risk surfaces render in the light theme (PNGs under NSTemporaryDirectory, not committed).
@MainActor
struct HighRiskRenderTests {
    private func render(_ view: some View, name: String) throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-high-risk", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let renderer = ImageRenderer(
            content: view
                .environment(\.colorScheme, .light)
                .padding(Theme.Spacing.pageMargin)
                .background(Theme.Colors.surfaceDim)
        )
        renderer.scale = 2
        let image = try #require(renderer.nsImage)
        let tiff = try #require(image.tiffRepresentation)
        let rep = try #require(NSBitmapImageRep(data: tiff))
        let png = try #require(rep.representation(using: .png, properties: [:]))
        let url = dir.appendingPathComponent("\(name).png")
        try png.write(to: url)
        #expect(FileManager.default.fileExists(atPath: url.path))
    }

    @Test func rendersTheSettingsPiecesAndTheCaution() throws {
        try render(HighRiskSourceField(isOn: .constant(true)).frame(width: 440), name: "field-on")
        try render(HighRiskSourceField(isOn: .constant(false)).frame(width: 440), name: "field-off")
        try render(HighRiskSourceBadge(), name: "badge")
        try render(HighRiskCautionBanner(sourceName: "cloudflare-demo").frame(width: 440), name: "caution")
        try render(HighRiskCautionBanner(sourceName: nil).frame(width: 440), name: "caution-unnamed")
    }

    @Test func rendersApprovalPanelsForAHighRiskRequest() throws {
        let started = Date()
        func pending(subject: GrantSubject?, broad: [BroadReason]) -> PendingAuthorizationSummary {
            PendingAuthorizationSummary(
                request: AuthorizationRequest(
                    id: UUID(),
                    clientProduct: "claude",
                    clientName: "Claude Code",
                    processChain: "claude",
                    agentPID: 1,
                    owner: "cloudflare-demo",
                    repositories: [],
                    permissions: [:],
                    ttlHours: 1,
                    unverifiedReason: "terragrunt plan",
                    broadReasons: broad,
                    subject: subject,
                    kvUID: "kv_7f3a9c",
                    kvRequestedKeys: ["CF_DNS_TOKEN"],
                    highRiskSource: true
                ),
                startedAt: started,
                deadline: started.addingTimeInterval(180),
                waiters: 1
            )
        }
        let kv = pending(subject: .kv(sourceID: UUID()), broad: [])
        #expect(kv.request.highRiskSourceName == "cloudflare-demo")
        try render(
            AuthorizationRequestPanel(item: kv, biometryAvailable: true, onAllow: {}, onDeny: {})
                .frame(width: Theme.Layout.approvalWindowIdealWidth),
            name: "panel-kv"
        )
        let github = pending(subject: nil, broad: [.highRiskSource])
        try render(
            AuthorizationRequestPanel(item: github, biometryAvailable: true, onAllow: {}, onDeny: {})
                .frame(width: Theme.Layout.approvalWindowIdealWidth),
            name: "panel-github-broad"
        )
    }

    @Test func theApprovalTextShowsTheOrdinaryGrantLifetime() {
        let text = UIFormatting.approvalTouchIDDescription(ttlSeconds: 3600, owner: "acme")
        #expect(text == "Unseals key and opens 3600 s login for acme.")
    }
}
