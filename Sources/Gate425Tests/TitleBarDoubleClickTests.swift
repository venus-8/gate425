import Testing
@testable import Gate425

struct TitleBarDoubleClickTests {
    @Test func mapsMinimizeToMinimize() {
        #expect(titleBarDoubleClickAction(setting: "Minimize") == .minimize)
    }

    @Test func mapsNoneToNone() {
        #expect(titleBarDoubleClickAction(setting: "None") == .none)
    }

    @Test func mapsMaximizeAndOtherToZoom() {
        #expect(titleBarDoubleClickAction(setting: "Maximize") == .zoom)
        #expect(titleBarDoubleClickAction(setting: "Fill") == .zoom)
        #expect(titleBarDoubleClickAction(setting: "SomethingElse") == .zoom)
    }

    @Test func mapsAbsentToZoom() {
        #expect(titleBarDoubleClickAction(setting: nil) == .zoom)
    }
}
