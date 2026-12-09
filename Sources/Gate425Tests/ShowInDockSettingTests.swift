import AppKit
import Foundation
import Testing
@testable import Gate425

/// `ShowInDockSetting` defaults, persistence, and activation-policy mapping.
struct ShowInDockSettingTests {
    @Test func defaultsToOffAndMapsToAccessory() {
        let suite = "test.gate425.showInDock.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        #expect(ShowInDockSetting.load(from: defaults) == false)
        #expect(ShowInDockSetting.activationPolicy(showInDock: false) == .accessory)
        #expect(ShowInDockSetting.activationPolicy(showInDock: true) == .regular)
    }

    @Test func roundTripPersists() {
        let suite = "test.gate425.showInDock.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        ShowInDockSetting.save(true, to: defaults)
        #expect(ShowInDockSetting.load(from: defaults) == true)
        #expect(ShowInDockSetting.activationPolicy(showInDock: ShowInDockSetting.load(from: defaults)) == .regular)

        ShowInDockSetting.save(false, to: defaults)
        #expect(ShowInDockSetting.load(from: defaults) == false)
        #expect(ShowInDockSetting.activationPolicy(showInDock: ShowInDockSetting.load(from: defaults)) == .accessory)
    }
}
