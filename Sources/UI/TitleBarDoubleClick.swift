import AppKit
import SwiftUI

/// What a title-bar double-click should do, per System Settings → Desktop & Dock.
enum TitleBarDoubleClickAction: Equatable, Sendable {
    case zoom
    case minimize
    case none
}

/// Maps `AppleActionOnDoubleClick` (global domain) to the system title-bar action.
/// `"Minimize"` → miniaturize, `"None"` → nothing, anything else or absent → zoom (`performZoom`).
func titleBarDoubleClickAction(setting: String?) -> TitleBarDoubleClickAction {
    switch setting {
    case "Minimize": return .minimize
    case "None": return .none
    default: return .zoom
    }
}

/// Hit target behind custom title chrome: single-click drag, double-click follows
/// `AppleActionOnDoubleClick`. SwiftUI `onTapGesture(count: 2)` cannot coexist with
/// `NSWindow.performDrag`; AppKit `mouseDown` handles both.
///
/// With `.windowStyle(.hiddenTitleBar)` the host places this view in the title strip
/// via `.ignoresSafeArea(edges: .top)`, but only to the right of
/// `trafficLightsClearance`. XCTest `isHittable` is false while any accessibility
/// element covers the system buttons. `hitTest` returning nil and a trimmed
/// `accessibilityFrame` do not remove the SwiftUI element for that layout frame.
struct TitleChromeDragHandle: NSViewRepresentable {
    /// Width of the leading strip that must not steal traffic-light hits.
    /// Close / minimize / zoom sit in roughly the first 52–60 pt; 70 pt leaves margin.
    static let trafficLightsClearance: CGFloat = 70

    func makeNSView(context: Context) -> NSView { TitleChromeDragNSView() }
    func updateNSView(_ nsView: NSView, context: Context) {}
}

private final class TitleChromeDragNSView: NSView {
    override var mouseDownCanMoveWindow: Bool { false }

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        setAccessibilityElement(true)
        setAccessibilityRole(.group)
        setAccessibilityIdentifier("title.dragHandle")
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }

    override func mouseDown(with event: NSEvent) {
        guard let window else { return }
        if event.clickCount >= 2 {
            switch titleBarDoubleClickAction(
                setting: UserDefaults.standard.string(forKey: "AppleActionOnDoubleClick")
            ) {
            case .zoom: window.performZoom(nil)
            case .minimize: window.performMiniaturize(nil)
            case .none: break
            }
        } else {
            window.performDrag(with: event)
        }
    }
}
