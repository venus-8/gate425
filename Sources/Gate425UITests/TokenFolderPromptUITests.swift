import XCTest

/// The first-launch token folder window (#552). `-gate425-ui-test-stub` hides it unless
/// `-gate425-ui-test-first-launch` asks for it; the stub's defaults suite is empty at each launch,
/// so no folder is chosen. Runs in the repo's Tart guest, never on the host: it takes mouse,
/// keyboard and focus.
final class TokenFolderPromptUITests: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
    }

    @MainActor
    func testFirstLaunchWindowOpensThePickerAndCanBePostponed() throws {
        let app = XCUIApplication()
        app.launchArguments = [
            "-ApplePersistenceIgnoreState", "YES",
            "-gate425-ui-test-stub", "YES",
            "-gate425-ui-test-first-launch", "YES",
        ]
        app.launch()
        defer { app.terminate() }

        let prompt = app.windows["tokenFolderPrompt"]
        XCTAssertTrue(prompt.waitForExistence(timeout: 20), "no first-launch window; tree:\n\(app.debugDescription)")
        let later = prompt.buttons["tokenFolderPrompt.later"]
        let choose = prompt.buttons["tokenFolderPrompt.choose"]
        XCTAssertTrue(later.isHittable, "Later is covered; tree:\n\(app.debugDescription)")
        XCTAssertTrue(choose.isHittable, "Choose Folder… is covered; tree:\n\(app.debugDescription)")
        Thread.sleep(forTimeInterval: 1)
        attach(XCUIScreen.main.screenshot(), name: "token-folder-prompt-screen")
        attach(prompt.screenshot(), name: "token-folder-prompt-window")

        choose.click()
        let message = app.staticTexts["Choose a folder your AI agent can read."]
        XCTAssertTrue(message.waitForExistence(timeout: 15), "no folder picker; tree:\n\(app.debugDescription)")
        Thread.sleep(forTimeInterval: 1)
        attach(XCUIScreen.main.screenshot(), name: "token-folder-prompt-picker")
        app.typeKey(.escape, modifierFlags: [])
        XCTAssertTrue(message.waitForNonExistence(timeout: 10), "the picker did not close")
        XCTAssertTrue(prompt.exists, "cancelling the picker closed the window")

        later.click()
        XCTAssertTrue(prompt.waitForNonExistence(timeout: 10), "Later did not close the window")
    }

    @MainActor
    func testChoosingAFolderClosesTheFirstLaunchWindow() throws {
        let app = XCUIApplication()
        app.launchArguments = [
            "-ApplePersistenceIgnoreState", "YES",
            "-gate425-ui-test-stub", "YES",
            "-gate425-ui-test-first-launch", "YES",
        ]
        app.launch()
        defer { app.terminate() }

        let prompt = app.windows["tokenFolderPrompt"]
        XCTAssertTrue(prompt.waitForExistence(timeout: 20), "no first-launch window; tree:\n\(app.debugDescription)")
        prompt.buttons["tokenFolderPrompt.choose"].click()
        // The panel opens in the home folder, so its default button picks that folder.
        let pick = app.buttons["OKButton"]
        XCTAssertTrue(pick.waitForExistence(timeout: 15), "no folder picker; tree:\n\(app.debugDescription)")
        pick.click()
        XCTAssertTrue(prompt.waitForNonExistence(timeout: 10), "window stayed after choosing; tree:\n\(app.debugDescription)")
    }

    @MainActor
    func testStubLaunchShowsNoFirstLaunchWindow() throws {
        let app = XCUIApplication()
        app.launchArguments = ["-ApplePersistenceIgnoreState", "YES", "-gate425-ui-test-stub", "YES"]
        app.launch()
        defer { app.terminate() }

        XCTAssertTrue(app.windows.firstMatch.waitForExistence(timeout: 20), "main window did not appear")
        XCTAssertFalse(app.windows["tokenFolderPrompt"].waitForExistence(timeout: 3))
    }

    @MainActor
    private func attach(_ screenshot: XCUIScreenshot, name: String) {
        let attachment = XCTAttachment(screenshot: screenshot)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }
}
