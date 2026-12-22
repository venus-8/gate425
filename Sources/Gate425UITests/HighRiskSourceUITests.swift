import XCTest

/// High-risk sources (#470). The app runs with `-gate425-ui-test-stub`, a DEBUG-only mode that
/// keeps the KV source list in a throwaway defaults suite, the KV secrets in memory and replaces
/// Touch ID with an unevaluated context: no keychain item and no sensor is involved. Runs in the
/// repo's Tart guest (`make e2e-guest`), never on the host: it takes mouse, keyboard and focus.
final class HighRiskSourceUITests: XCTestCase {
    private let fieldID = "high-risk-secret-field"
    private let badgeID = "source-high-risk-badge"
    private let cautionID = "approval-high-risk-caution"

    override func setUp() {
        continueAfterFailure = false
    }

    @MainActor
    private func launchApp(extraArguments: [String] = []) -> XCUIApplication {
        let app = XCUIApplication()
        // Every argument comes as a `-key value` pair: a leftover word is a file to open for AppKit,
        // and such a launch shows no main window. No window state from an earlier run is restored.
        app.launchArguments = [
            "-ApplePersistenceIgnoreState", "YES",
            "-gate425-ui-test-stub", "YES",
            "-settings.selectedTab", "sources",
        ] + extraArguments
        app.launch()
        return app
    }

    @MainActor
    private func openSources(_ app: XCUIApplication) {
        XCTAssertTrue(app.windows.firstMatch.waitForExistence(timeout: 20), "main window did not appear")
        let settings = app.buttons.matching(NSPredicate(format: "label CONTAINS 'Settings'")).firstMatch
        XCTAssertTrue(settings.waitForExistence(timeout: 10), "Settings button not found; tree:\n\(app.debugDescription)")
        settings.click()
        XCTAssertTrue(
            app.buttons["Add Source…"].firstMatch.waitForExistence(timeout: 15),
            "Settings → Sources did not open; tree:\n\(app.debugDescription)"
        )
    }

    /// Add Source → the type button → the provider's sheet. Returns once that sheet is up.
    @MainActor
    private func openAddSheet(_ app: XCUIApplication, kind: String) {
        app.buttons["Add Source…"].firstMatch.click()
        let picker = app.sheets.firstMatch
        XCTAssertTrue(picker.waitForExistence(timeout: 10), "type chooser did not open")
        let type = picker.buttons.matching(NSPredicate(format: "label CONTAINS %@", kind)).firstMatch
        XCTAssertTrue(type.waitForExistence(timeout: 5), "no \(kind) button in the type chooser")
        type.click()
    }

    @MainActor
    private func isTicked(_ box: XCUIElement) -> Bool {
        "\(box.value ?? "")" == "1"
    }

    /// #522: ticking "Enable source group grants" must redraw the box, unlock "Manage…" and the
    /// member-limit stepper, and the stepper must show the value it saved.
    @MainActor
    func testEnablingSourceGroupsUnlocksManageAndTheMemberLimit() throws {
        let app = launchApp()
        defer { app.terminate() }
        openSources(app)

        let enable = app.checkBoxes["Enable source group grants"]
        XCTAssertTrue(enable.waitForExistence(timeout: 10), "no source group box; tree:\n\(app.debugDescription)")
        let manage = app.buttons["Manage…"].firstMatch
        XCTAssertFalse(isTicked(enable), "source groups are on by default")
        XCTAssertFalse(manage.isEnabled, "Manage… is enabled while source groups are off")

        enable.click()
        XCTAssertTrue(wait { manage.isEnabled }, "Manage… stayed disabled after ticking the box; tree:\n\(app.debugDescription)")
        XCTAssertTrue(isTicked(enable), "the box did not show as ticked")

        let limit = app.staticTexts["source-group-member-limit"]
        XCTAssertTrue(limit.waitForExistence(timeout: 5), "no member limit value; tree:\n\(app.debugDescription)")
        XCTAssertEqual(limit.value as? String, "10")
        app.steppers.firstMatch.incrementArrows.firstMatch.click()
        XCTAssertTrue(wait { limit.value as? String == "11" }, "stepper up: \(limit.value ?? "")")
        app.steppers.firstMatch.decrementArrows.firstMatch.click()
        XCTAssertTrue(wait { limit.value as? String == "10" }, "stepper down: \(limit.value ?? "")")
        attach(app.windows.firstMatch, name: "sources-source-groups-on")

        enable.click()
        XCTAssertTrue(wait { !manage.isEnabled }, "Manage… stayed enabled after unticking the box")
        XCTAssertFalse(isTicked(enable))
    }

    /// #522: the Manage sheet lists a saved source with a box that can be clicked, and a saved
    /// label shows up in the sheet. Source groups start on through the argument domain, so this
    /// does not depend on the box that the test above drives.
    @MainActor
    func testManageSheetSavesALabelWithASource() throws {
        let app = launchApp(extraArguments: ["-sourceGroups.enabled", "<true/>"])
        defer { app.terminate() }
        openSources(app)

        openAddSheet(app, kind: "KV")
        let name = app.textFields["kv-name-field"]
        XCTAssertTrue(name.waitForExistence(timeout: 10), "KV add sheet did not open")
        name.click()
        name.typeText("ui-group-source")
        app.textFields["kv-key-field"].firstMatch.click()
        app.textFields["kv-key-field"].firstMatch.typeText("UI_TOKEN")
        app.secureTextFields["kv-value-field"].firstMatch.click()
        app.secureTextFields["kv-value-field"].firstMatch.typeText("not-a-real-secret")
        app.buttons["Seal & Import"].click()
        XCTAssertTrue(app.buttons["Edit"].firstMatch.waitForExistence(timeout: 15), "saved KV source did not appear")

        let manage = app.buttons["Manage…"].firstMatch
        XCTAssertTrue(wait { manage.isEnabled }, "Manage… is disabled; tree:\n\(app.debugDescription)")
        manage.click()
        let sheet = app.sheets.firstMatch
        XCTAssertTrue(sheet.buttons["Save label"].waitForExistence(timeout: 10), "Manage sheet did not open")
        attach(sheet, name: "source-groups-manage-sheet")

        let member = sheet.checkBoxes["ui-group-source"]
        XCTAssertTrue(member.waitForExistence(timeout: 5), "no source box in the sheet; tree:\n\(app.debugDescription)")
        XCTAssertTrue(member.isHittable, "the source box cannot be clicked; tree:\n\(app.debugDescription)")
        let label = sheet.textFields.firstMatch
        label.click()
        label.typeText("ui-team")
        member.click()
        XCTAssertTrue(isTicked(member), "the source box did not tick")
        sheet.buttons["Save label"].click()

        XCTAssertTrue(sheet.buttons["ui-team"].waitForExistence(timeout: 5), "the saved label is not listed; tree:\n\(app.debugDescription)")
        attach(sheet, name: "source-groups-label-saved")
    }

    @MainActor
    private func wait(_ condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(10)
        while !condition(), Date() < deadline { Thread.sleep(forTimeInterval: 0.2) }
        return condition()
    }

    @MainActor
    private func attach(_ element: XCUIElement, name: String) {
        let attachment = XCTAttachment(screenshot: element.screenshot())
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    /// Every provider's Add sheet carries the "High-risk secret" row, unticked by default.
    @MainActor
    func testEveryProviderAddSheetHasTheHighRiskRow() throws {
        let app = launchApp()
        defer { app.terminate() }
        openSources(app)

        let kinds = ["GitHub", "Kubernetes", "Infisical", "AWS", "KV"]
        app.buttons["Add Source…"].firstMatch.click()
        let picker = app.sheets.firstMatch
        XCTAssertTrue(picker.waitForExistence(timeout: 10))
        picker.buttons["Cancel"].click()
        XCTAssertTrue(picker.waitForNonExistence(timeout: 5))

        for kind in kinds {
            openAddSheet(app, kind: kind)
            let box = app.checkBoxes[fieldID]
            XCTAssertTrue(box.waitForExistence(timeout: 10), "\(kind): no High-risk secret row; tree:\n\(app.debugDescription)")
            XCTAssertFalse(isTicked(box), "\(kind): High-risk secret is ticked by default")
            let sheet = app.sheets.firstMatch
            sheet.buttons["Cancel"].click()
            XCTAssertTrue(box.waitForNonExistence(timeout: 5), "\(kind): sheet did not close")
        }
    }

    /// Add a KV source with the box ticked: its row shows the badge. Edit it, untick: the badge goes.
    @MainActor
    func testKVSourceImportedHighRiskShowsBadgeAndEditClearsIt() throws {
        let app = launchApp()
        defer { app.terminate() }
        openSources(app)
        XCTAssertFalse(app.staticTexts[badgeID].exists, "a fresh stub store already has a high-risk row")

        openAddSheet(app, kind: "KV")
        let name = app.textFields["kv-name-field"]
        XCTAssertTrue(name.waitForExistence(timeout: 10), "KV add sheet did not open")
        name.click()
        name.typeText("ui-kv-source")
        let key = app.textFields["kv-key-field"].firstMatch
        key.click()
        key.typeText("UI_TOKEN")
        let value = app.secureTextFields["kv-value-field"].firstMatch
        value.click()
        value.typeText("not-a-real-secret")
        let box = app.checkBoxes[fieldID]
        XCTAssertTrue(box.exists)
        box.click()
        XCTAssertTrue(isTicked(box), "the High-risk secret box did not tick")
        app.buttons["Seal & Import"].click()

        let badge = app.staticTexts[badgeID]
        XCTAssertTrue(badge.waitForExistence(timeout: 15), "no High-risk badge on the imported KV row; tree:\n\(app.debugDescription)")

        app.buttons["Edit"].firstMatch.click()
        let editBox = app.checkBoxes[fieldID]
        XCTAssertTrue(editBox.waitForExistence(timeout: 10), "KV edit sheet has no High-risk secret row")
        let deadline = Date().addingTimeInterval(10)
        while !isTicked(editBox), Date() < deadline { Thread.sleep(forTimeInterval: 0.2) }
        XCTAssertTrue(isTicked(editBox), "the edit sheet did not show the saved High-risk mark")
        editBox.click()
        XCTAssertFalse(isTicked(editBox))
        let save = app.buttons["Save"]
        let saveDeadline = Date().addingTimeInterval(15)
        while !save.isEnabled, Date() < saveDeadline { Thread.sleep(forTimeInterval: 0.2) }
        save.click()

        XCTAssertTrue(badge.waitForNonExistence(timeout: 15), "the High-risk badge stayed after Edit cleared it")
    }

    /// Settings → Sources is the shipped route: a saved KV value is hidden on Edit by default,
    /// and the eye control reveals that exact in-memory stub value without any real credential.
    @MainActor
    func testSavedKVValueCanBeRevealedAndHiddenFromSourcesEdit() throws {
        let app = launchApp()
        defer { app.terminate() }
        openSources(app)
        openAddSheet(app, kind: "KV")
        app.textFields["kv-name-field"].click()
        app.textFields["kv-name-field"].typeText("ui-kv-reveal")
        app.textFields["kv-key-field"].firstMatch.click()
        app.textFields["kv-key-field"].firstMatch.typeText("UI_TOKEN")
        app.secureTextFields["kv-value-field"].firstMatch.click()
        app.secureTextFields["kv-value-field"].firstMatch.typeText("synthetic-saved-value")
        app.buttons["Seal & Import"].click()

        let edit = app.buttons["Edit"].firstMatch
        XCTAssertTrue(edit.waitForExistence(timeout: 10), "saved KV source did not appear")
        edit.click()
        let reveal = app.buttons["Show value"].firstMatch
        XCTAssertTrue(reveal.waitForExistence(timeout: 10), "saved KV edit did not expose a reveal control")
        XCTAssertTrue(app.secureTextFields["kv-value-field"].exists, "saved value should start hidden")
        reveal.click()
        XCTAssertTrue(app.textFields["kv-value-field"].firstMatch.waitForExistence(timeout: 5))
        XCTAssertEqual(app.textFields["kv-value-field"].firstMatch.value as? String, "synthetic-saved-value")
        app.buttons["Hide value"].firstMatch.click()
        XCTAssertTrue(app.secureTextFields["kv-value-field"].firstMatch.waitForExistence(timeout: 5))
    }

    /// A request for a high-risk source puts the caution on the approval panel. Deny needs no Touch ID.
    /// The main window lists the pending request inline and also presents it as a sheet (same panel,
    /// same buttons, `GrantsWindowView`), so every query is scoped to the sheet the owner answers in.
    @MainActor
    func testApprovalPanelShowsTheCautionForAHighRiskRequest() throws {
        let app = launchApp(extraArguments: ["-gate425-ui-test-pending-high-risk", "YES"])
        defer { app.terminate() }
        XCTAssertTrue(app.windows.firstMatch.waitForExistence(timeout: 20), "main window did not appear")

        let sheet = app.sheets.firstMatch
        XCTAssertTrue(sheet.waitForExistence(timeout: 30), "no approval sheet; tree:\n\(app.debugDescription)")

        let caution = sheet.descendants(matching: .any).matching(identifier: cautionID).firstMatch
        XCTAssertTrue(caution.waitForExistence(timeout: 30), "no caution on the approval panel; tree:\n\(app.debugDescription)")
        let text = "\(caution.label) \(caution.value ?? "")"
        XCTAssertTrue(text.contains("High-risk source"), "caution text: \(text)")
        XCTAssertTrue(text.contains("ui-high-risk-kv"), "caution does not name the source: \(text)")

        let lifetime = sheet.staticTexts["approval-grant-lifetime-value"]
        XCTAssertTrue(lifetime.waitForExistence(timeout: 5), "the panel does not show the grant lifetime; tree:\n\(app.debugDescription)")
        let duration = (lifetime.value as? String) ?? lifetime.label
        XCTAssertTrue(duration.range(of: #"^\d+ s$"#, options: .regularExpression) != nil, "grant lifetime value: \(duration)")

        let deny = sheet.buttons["Deny Request"]
        XCTAssertTrue(deny.waitForExistence(timeout: 5))
        deny.click()
        XCTAssertTrue(sheet.waitForNonExistence(timeout: 15), "the sheet stayed after Deny")
        XCTAssertTrue(
            app.descendants(matching: .any).matching(identifier: cautionID).firstMatch.waitForNonExistence(timeout: 15),
            "the panel stayed after Deny"
        )
    }
}
