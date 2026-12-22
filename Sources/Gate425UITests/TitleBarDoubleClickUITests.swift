import XCTest

/// Reproduction: a double-click on the main window's custom title chrome must do what
/// `AppleActionOnDoubleClick` says. Runs in the repo's Tart guest,
/// never on the host: it takes mouse and focus. The window frame is autosaved by AppKit, so every launch
/// overrides it (`launchApp`): a test starts from the default size, whatever an earlier one left.
/// It also marks the first-launch token folder window as shown, which would cover the chrome row.
final class TitleBarDoubleClickUITests: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
    }

    /// Double-click on the empty part of the chrome row (the region `TitleChromeDragHandle` covers).
    @MainActor
    func testDoubleClickOnTitleChromeFollowsAppleActionOnDoubleClick() throws {
        try runDoubleClick(region: "chrome row") { window, handle, handleFound in
            // Left quarter of the row: empty chrome, clear of the Settings… button on the right.
            handleFound
                ? handle.coordinate(withNormalizedOffset: CGVector(dx: 0.15, dy: 0.5))
                : window.coordinate(withNormalizedOffset: .zero).withOffset(CGVector(dx: window.frame.width * 0.15, dy: 48))
        }
    }

    /// Double-click in the strip above the chrome row: the system title-bar area of the hidden-title-bar window.
    @MainActor
    func testDoubleClickOnTopStripFollowsAppleActionOnDoubleClick() throws {
        try runDoubleClick(region: "top strip") { window, _, _ in
            window.coordinate(withNormalizedOffset: .zero).withOffset(CGVector(dx: window.frame.width * 0.5, dy: 12))
        }
    }

    /// The handle covers the traffic-light strip and passes its leading points through (`hitTest`):
    /// the standard buttons must stay hittable and the green button (full screen on macOS 27; Option-click zooms) must still work.
    @MainActor
    func testTrafficLightButtonsStillWork() throws {
        let app = launchApp()
        defer { app.terminate() }

        let window = app.windows.firstMatch
        XCTAssertTrue(window.waitForExistence(timeout: 20), "main window did not appear")
        let close = window.buttons[XCUIIdentifierCloseWindow]
        // Both identifiers are real: FullScreenWindow on some macOS 27 hosts, ZoomWindow in the Tart guest.
        let zoomFullScreen = window.buttons[XCUIIdentifierFullScreenWindow]
        let zoomZoom = window.buttons[XCUIIdentifierZoomWindow]
        let zoom: XCUIElement
        if zoomFullScreen.waitForExistence(timeout: 5) {
            zoom = zoomFullScreen
        } else if zoomZoom.waitForExistence(timeout: 5) {
            zoom = zoomZoom
        } else {
            record("[traffic lights] zoom button not found; tree:\n\(app.debugDescription)")
            attachScreenshot(window, name: "traffic-lights-missing")
            zoom = zoomFullScreen
        }
        XCTAssertTrue(zoom.exists, "zoom button not found")

        let before = window.frame
        record("[traffic lights] frameBefore=\(before) close=\(close.frame) closeHittable=\(close.isHittable) zoom=\(zoom.frame) zoomHittable=\(zoom.isHittable)")
        attachScreenshot(window, name: "traffic-lights-before")
        XCTAssertTrue(close.isHittable, "close button not hittable: the handle swallows it")
        XCTAssertTrue(zoom.isHittable, "zoom button not hittable: the handle swallows it")

        XCUIElement.perform(withKeyModifiers: .option) { zoom.click() }
        Thread.sleep(forTimeInterval: 1.5)

        let after = window.frame
        record("[traffic lights] frameAfter=\(after) windowExists=\(window.exists)")
        attachScreenshot(window, name: "traffic-lights-after")
        XCTAssertTrue(
            [after.width - before.width, after.height - before.height, after.minX - before.minX, after.minY - before.minY]
                .contains { abs($0) > 20 },
            "Option-click on the green button did not change the frame, \(before) -> \(after)"
        )
    }

    /// The empty autosaved frame and the ignored window state apply to this launch only. A window that
    /// starts zoomed cannot be moved by a zoom, and every assertion here is about the frame moving.
    @MainActor
    private func launchApp() -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = [
            "-ApplePersistenceIgnoreState", "YES", "-NSWindow Frame main", "", "-tokenFolderPromptShown", "YES",
        ]
        app.launch()
        return app
    }

    @MainActor
    private func runDoubleClick(
        region: String,
        target: (XCUIElement, XCUIElement, Bool) -> XCUICoordinate
    ) throws {
        let app = launchApp()
        defer { app.terminate() }

        let window = app.windows.firstMatch
        XCTAssertTrue(window.waitForExistence(timeout: 20), "main window did not appear")

        // Same read the app does in TitleChromeDragNSView.mouseDown (global domain).
        let setting = UserDefaults.standard.string(forKey: "AppleActionOnDoubleClick")
        let before = window.frame
        let handle = app.descendants(matching: .any)["title.dragHandle"]
        let handleFound = handle.waitForExistence(timeout: 5)
        record("[\(region)] setting=\(setting ?? "<absent>") frameBefore=\(before) handleFound=\(handleFound) handleFrame=\(handle.exists ? "\(handle.frame)" : "-")")
        attachScreenshot(window, name: "\(region)-before")

        target(window, handle, handleFound).doubleClick()
        Thread.sleep(forTimeInterval: 1.5)

        let after = window.frame
        record("[\(region)] frameAfter=\(after) windowExists=\(window.exists) hittable=\(window.isHittable)")
        attachScreenshot(window, name: "\(region)-after")

        // A zoom moves the frame by hundreds of points; 20 pt ignores the settling of a just-restored window.
        let moved = [after.width - before.width, after.height - before.height, after.minX - before.minX, after.minY - before.minY].contains { abs($0) > 20 }

        switch setting {
        case "Minimize":
            XCTAssertFalse(window.isHittable, "Minimize: window still on screen after the \(region) double-click (frame \(before) -> \(after))")
        case "None":
            XCTAssertFalse(moved, "None: frame changed, \(before) -> \(after)")
        default:
            XCTAssertTrue(moved, "Zoom (setting \(setting ?? "<absent>")): window frame unchanged after the \(region) double-click, \(before) -> \(after)")
        }
    }

    private func record(_ line: String) {
        print("TitleBarDoubleClickUITests: \(line)")
        let attachment = XCTAttachment(string: line)
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    @MainActor
    private func attachScreenshot(_ element: XCUIElement, name: String) {
        guard element.exists else { return }
        let attachment = XCTAttachment(screenshot: element.screenshot())
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }
}
