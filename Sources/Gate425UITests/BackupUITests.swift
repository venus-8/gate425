import XCTest

/// The owner's backup round trip through Settings → Backup, with the real save and open panels.
/// The app runs with `-gate425-ui-test-stub`: the source lists live in a throwaway defaults suite,
/// the secrets in memory and Touch ID is replaced by an unevaluated context. Runs in the repo's
/// Tart guest (`make e2e-guest`), never on the host: it takes mouse, keyboard and focus.
final class BackupUITests: XCTestCase {
    override func setUp() {
        continueAfterFailure = false
    }

    @MainActor
    func testExportThenRestoreBringsARemovedSourceBack() throws {
        let app = XCUIApplication()
        app.launchArguments = [
            "-ApplePersistenceIgnoreState", "YES",
            "-gate425-ui-test-stub", "YES",
        ]
        app.launch()
        defer { app.terminate() }
        XCTAssertTrue(app.windows.firstMatch.waitForExistence(timeout: 20), "main window did not appear")
        let settings = app.buttons.matching(NSPredicate(format: "label CONTAINS 'Settings'")).firstMatch
        XCTAssertTrue(settings.waitForExistence(timeout: 10), "Settings button not found; tree:\n\(app.debugDescription)")
        settings.click()
        app.buttons["Sources"].click()
        addKVSource(app)
        app.buttons["Backup"].click()
        attach(app.windows["com_apple_SwiftUI_Settings_window"], name: "backup-header")

        // Export: the key sheet, then the real save panel.
        let export = app.buttons["Export Backup…"].firstMatch
        XCTAssertTrue(export.waitForExistence(timeout: 10), "no Export button; tree:\n\(app.debugDescription)")
        export.click()
        let keyText = app.staticTexts["backup-recovery-key"]
        XCTAssertTrue(keyText.waitForExistence(timeout: 15), "no recovery key; tree:\n\(app.debugDescription)")
        let key = (keyText.value as? String).flatMap { $0.isEmpty ? nil : $0 } ?? keyText.label
        XCTAssertNotNil(
            key.range(of: #"^([A-Z2-7]{4}-){13}[A-Z2-7]{4}$"#, options: .regularExpression),
            "recovery key shape"
        )
        attach(app.windows.firstMatch, name: "backup-recovery-key")
        app.buttons["Save backup file…"].click()
        confirm(panel: "save-panel", in: app)
        let done = app.buttons["Done"]
        XCTAssertTrue(done.waitForExistence(timeout: 15), "the file was not saved; tree:\n\(app.debugDescription)")
        attach(app.windows.firstMatch, name: "backup-saved")
        done.click()

        // Lose the source.
        app.buttons["Sources"].click()
        app.buttons["Remove"].firstMatch.click()
        let dialog = app.sheets.firstMatch
        XCTAssertTrue(dialog.waitForExistence(timeout: 10), "no removal question")
        dialog.buttons["Remove"].click()
        XCTAssertTrue(app.buttons["Edit"].firstMatch.waitForNonExistence(timeout: 10), "the source was not removed")

        // Restore: the real open panel, the key, the preview, the write.
        app.buttons["Backup"].click()
        app.buttons["Restore from Backup…"].firstMatch.click()
        let open = panel("open-panel", in: app)
        let file = open.descendants(matching: .any)
            .matching(NSPredicate(format: "value ENDSWITH '.gate425backup'")).firstMatch
        XCTAssertTrue(file.waitForExistence(timeout: 10), "the saved file is not offered; tree:\n\(app.debugDescription)")
        // The panel opens on the directory itself, with the focus in its column; its only file is one
        // column to the right, possibly scrolled out of reach of a click.
        if !open.buttons["OKButton"].isEnabled { app.typeKey(.rightArrow, modifierFlags: []) }
        confirm(panel: "open-panel", in: app)
        let field = app.secureTextFields["backup-restore-key"]
        XCTAssertTrue(field.waitForExistence(timeout: 15), "no key field; tree:\n\(app.debugDescription)")
        field.click()
        field.typeText(key.lowercased().replacingOccurrences(of: "-", with: " "))
        app.buttons["Open"].firstMatch.click()
        let row = app.staticTexts.matching(
            NSPredicate(format: "value CONTAINS 'ui-backup-source: will be restored'")
        ).firstMatch
        XCTAssertTrue(row.waitForExistence(timeout: 15), "no preview row; tree:\n\(app.debugDescription)")
        attach(app.windows.firstMatch, name: "backup-preview")
        app.sheets.firstMatch.buttons["Restore"].click()
        XCTAssertTrue(app.buttons["Done"].waitForExistence(timeout: 15), "no result; tree:\n\(app.debugDescription)")
        attach(app.windows.firstMatch, name: "backup-restored")
        app.buttons["Done"].click()

        // The restored source holds its value.
        app.buttons["Sources"].click()
        let edit = app.buttons["Edit"].firstMatch
        XCTAssertTrue(edit.waitForExistence(timeout: 15), "the source did not come back")
        edit.click()
        let reveal = app.buttons["Show value"].firstMatch
        XCTAssertTrue(reveal.waitForExistence(timeout: 10), "no reveal control")
        reveal.click()
        let value = app.textFields["kv-value-field"].firstMatch
        XCTAssertTrue(value.waitForExistence(timeout: 5))
        XCTAssertEqual(value.value as? String, "synthetic-backup-value")
    }

    @MainActor
    private func addKVSource(_ app: XCUIApplication) {
        let add = app.buttons["Add Source…"].firstMatch
        XCTAssertTrue(add.waitForExistence(timeout: 15), "Settings → Sources did not open; tree:\n\(app.debugDescription)")
        add.click()
        let picker = app.sheets.firstMatch
        XCTAssertTrue(picker.waitForExistence(timeout: 10), "type chooser did not open")
        picker.buttons.matching(NSPredicate(format: "label CONTAINS 'KV'")).firstMatch.click()
        let name = app.textFields["kv-name-field"]
        XCTAssertTrue(name.waitForExistence(timeout: 10), "KV add sheet did not open")
        name.click()
        name.typeText("ui-backup-source")
        app.textFields["kv-key-field"].firstMatch.click()
        app.textFields["kv-key-field"].firstMatch.typeText("UI_TOKEN")
        app.secureTextFields["kv-value-field"].firstMatch.click()
        app.secureTextFields["kv-value-field"].firstMatch.typeText("synthetic-backup-value")
        app.buttons["Seal & Import"].click()
        XCTAssertTrue(app.buttons["Edit"].firstMatch.waitForExistence(timeout: 15), "saved KV source did not appear")
    }

    /// AppKit's panels keep these identifiers; they show as a dialog, a sheet or a window.
    @MainActor
    private func panel(_ identifier: String, in app: XCUIApplication) -> XCUIElement {
        let panel = app.descendants(matching: .any).matching(identifier: identifier).firstMatch
        XCTAssertTrue(panel.waitForExistence(timeout: 15), "no \(identifier); tree:\n\(app.debugDescription)")
        return panel
    }

    @MainActor
    private func confirm(panel identifier: String, in app: XCUIApplication) {
        let button = panel(identifier, in: app).buttons["OKButton"]
        XCTAssertTrue(button.waitForExistence(timeout: 10), "no confirm button; tree:\n\(app.debugDescription)")
        XCTAssertTrue(button.isEnabled, "nothing to confirm; tree:\n\(app.debugDescription)")
        button.click()
    }

    @MainActor
    private func attach(_ element: XCUIElement, name: String) {
        let attachment = XCTAttachment(screenshot: element.screenshot())
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }
}
