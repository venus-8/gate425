import AppKit
import XCTest

final class SettingsScreensUITests: XCTestCase {
    private var darkAppearanceVerified = false
    override func setUp() { continueAfterFailure = false }

    override func tearDown() {
        MainActor.assumeIsolated { XCUIDevice.shared.appearance = .light }
        super.tearDown()
    }

    @MainActor
    private func launch(dark: Bool = false) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = ["-ApplePersistenceIgnoreState", "YES", "-gate425-ui-test-stub", "YES"]
        // The app follows the system appearance; an -AppleInterfaceStyle argument does not change it.
        XCUIDevice.shared.appearance = dark ? .dark : .light
        app.launch()
        let settings = app.buttons.matching(NSPredicate(format: "label CONTAINS 'Settings'")).firstMatch
        XCTAssertTrue(settings.waitForExistence(timeout: 20))
        settings.click()
        app.buttons["Sources"].click()
        XCTAssertTrue(app.buttons["Add Source…"].waitForExistence(timeout: 15))
        return app
    }

    @MainActor
    private func openKV(_ app: XCUIApplication) {
        app.buttons["Add Source…"].firstMatch.click()
        let sheet = app.sheets.firstMatch
        XCTAssertTrue(sheet.waitForExistence(timeout: 10))
        sheet.buttons["KV"].click()
        XCTAssertTrue(sheet.textFields["kv-name-field"].waitForExistence(timeout: 10))
    }

    @MainActor
    private func fillKV(_ app: XCUIApplication, name: String, highRisk: Bool = false) {
        let sheet = app.sheets.firstMatch
        sheet.textFields["kv-name-field"].click()
        sheet.textFields["kv-name-field"].typeText(name)
        sheet.textFields["kv-key-field"].firstMatch.click()
        sheet.textFields["kv-key-field"].firstMatch.typeText("UI_TOKEN")
        sheet.secureTextFields["kv-value-field"].firstMatch.click()
        sheet.secureTextFields["kv-value-field"].firstMatch.typeText("invented-value")
        if highRisk { sheet.checkBoxes["high-risk-secret-field"].click() }
    }

    @MainActor
    private func capture(_ app: XCUIApplication, _ name: String) {
        let screenshot = app.windows["com_apple_SwiftUI_Settings_window"].screenshot()
        if name == "dark-sources", let bitmap = NSBitmapImageRep(data: screenshot.pngRepresentation),
           let color = bitmap.colorAt(x: 10, y: bitmap.pixelsHigh / 5)?.usingColorSpace(.deviceRGB) {
            darkAppearanceVerified = (color.redComponent + color.greenComponent + color.blueComponent) / 3 < 0.5
        }
        let attachment = XCTAttachment(screenshot: screenshot)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    @MainActor
    func testEverySettingsScreenInLightAndDark() {
        for dark in [false, true] {
            let app = launch(dark: dark)
            let prefix = dark ? "dark" : "light"
            openKV(app)
            fillKV(app, name: "screen-ordinary")
            app.buttons["Seal & Import"].click()
            XCTAssertTrue(app.buttons["screen-ordinary"].waitForExistence(timeout: 15))
            openKV(app)
            fillKV(app, name: "screen-high-risk", highRisk: true)
            app.buttons["Seal & Import"].click()
            XCTAssertTrue(app.buttons["screen-high-risk"].waitForExistence(timeout: 15))
            app.buttons["Labels"].click()
            app.buttons["New Label…"].click()
            let labelSheet = app.sheets.firstMatch
            XCTAssertTrue(labelSheet.buttons["Save Label"].waitForExistence(timeout: 10))
            capture(app, "\(prefix)-new-label")
            labelSheet.textFields.firstMatch.click()
            labelSheet.textFields.firstMatch.typeText("screen-label")
            labelSheet.checkBoxes["screen-ordinary"].click()
            labelSheet.buttons["Save Label"].click()
            XCTAssertTrue(app.buttons["screen-label"].waitForExistence(timeout: 10))
            app.buttons["Edit"].firstMatch.click()
            XCTAssertTrue(app.sheets.firstMatch.buttons["Save Label"].waitForExistence(timeout: 10))
            capture(app, "\(prefix)-edit-label")
            app.sheets.firstMatch.buttons["Cancel"].click()
            for (tab, name) in [("Sources", "sources"), ("Labels", "labels"), ("Grants", "grants"), ("Gate & Relays", "gate-relays"), ("MCP", "mcp"), ("Backup", "backup"), ("About", "about")] {
                app.buttons[tab].click()
                capture(app, "\(prefix)-\(name)")
            }
            app.buttons["Sources"].click()
            app.buttons["Add Source…"].firstMatch.click()
            for kind in ["GitHub", "Kubernetes", "Infisical", "AWS", "KV"] {
                let sheet = app.sheets.firstMatch
                XCTAssertTrue(sheet.buttons[kind].waitForExistence(timeout: 10))
                sheet.buttons[kind].click()
                capture(app, "\(prefix)-add-\(kind.lowercased())")
            }
            app.sheets.firstMatch.buttons["Add label…"].click()
            XCTAssertTrue(app.textFields["Type label name…"].waitForExistence(timeout: 5))
            capture(app, "\(prefix)-label-popover")
            app.typeKey(.escape, modifierFlags: [])
            app.sheets.firstMatch.buttons["Cancel"].click()
            app.buttons["Edit"].firstMatch.click()
            XCTAssertTrue(app.textFields["kv-name-field"].waitForExistence(timeout: 10))
            capture(app, "\(prefix)-edit-kv")
            app.terminate()
        }
        XCTAssertTrue(darkAppearanceVerified, "Dark launch must produce a dark window")
    }

    @MainActor
    func testTypeSwitchClearsDraftAndEditHasNoTypeSelector() {
        let app = launch()
        defer { app.terminate() }
        openKV(app)
        fillKV(app, name: "discard-this")
        app.sheets.firstMatch.buttons["AWS"].click()
        app.sheets.firstMatch.buttons["KV"].click()
        XCTAssertEqual(app.textFields["kv-name-field"].value as? String, "")
        XCTAssertEqual(app.textFields["kv-key-field"].firstMatch.value as? String, "")
        XCTAssertEqual(app.secureTextFields["kv-value-field"].firstMatch.value as? String ?? "", "")
        fillKV(app, name: "retained-source")
        app.buttons["Seal & Import"].click()
        XCTAssertTrue(app.buttons["Edit"].firstMatch.waitForExistence(timeout: 15))
        app.buttons["Edit"].firstMatch.click()
        XCTAssertTrue(app.textFields["kv-name-field"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.sheets.firstMatch.buttons["GitHub"].exists, "edit must not expose the source type selector")
    }

    @MainActor
    func testCreateLabelDuringKVImport() {
        let app = launch()
        defer { app.terminate() }
        openKV(app)
        fillKV(app, name: "label-source")
        app.buttons["Add label…"].click()
        let field = app.textFields["Type label name…"]
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        field.click()
        field.typeText("import-label\n")
        app.buttons["Seal & Import"].click()
        XCTAssertTrue(app.buttons["label-source"].waitForExistence(timeout: 15))
        XCTAssertTrue(app.staticTexts["import-label"].waitForExistence(timeout: 10))
        app.buttons["Labels"].click()
        XCTAssertTrue(app.buttons["import-label"].waitForExistence(timeout: 10))
        app.buttons["Edit"].firstMatch.click()
        let member = app.sheets.firstMatch.checkBoxes["label-source"]
        XCTAssertTrue(member.waitForExistence(timeout: 10))
        XCTAssertEqual("\(member.value ?? "")", "1")
    }

    @MainActor
    func testCopiesSourceNameUIDAndKey() {
        let app = launch()
        defer { app.terminate() }
        openKV(app)
        fillKV(app, name: "copy-source")
        app.buttons["Seal & Import"].click()
        let name = app.buttons["copy-source"]
        XCTAssertTrue(name.waitForExistence(timeout: 15))
        let uid = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'UID: '")).firstMatch
        XCTAssertTrue(uid.waitForExistence(timeout: 10))
        let uidText = String(uid.label.dropFirst("UID: ".count))
        XCTAssertFalse(uidText.isEmpty)
        for (button, expected) in [(name, "copy-source"), (uid, uidText), (app.buttons["UI_TOKEN"], "UI_TOKEN")] {
            XCTAssertTrue(button.waitForExistence(timeout: 10))
            button.click()
            XCTAssertEqual(NSPasteboard.general.string(forType: .string), expected)
            XCTAssertEqual(button.value as? String, "Copied")
        }
    }
}
