import AppKit
import SwiftUI

/// The one place that brings the app's single main window on screen .
///
/// The main scene is a singleton `Window(id: "main")`. The user can close it while the app keeps
/// running, and then an agent approval (a sheet nobody can see times out) still needs a window.
/// `show()` activates the app and fronts or re-opens that window.
///
/// `openWindow(id:)` on a singleton scene re-creates a closed window and merely fronts an existing
/// one, so calling it can never produce a second window. What it does not do is un-minimise, which
/// is why the tracked `NSWindow` is handled first.
@MainActor
final class MainWindowPresenter {
    /// Set by `MainWindowCapture` once the scene's content is on screen. Weak: a closed window must
    /// not be kept alive by this object.
    private(set) weak var window: NSWindow?
    private var openWindow: (() -> Void)?

    func attach(window: NSWindow?) { self.window = window }
    func attach(openWindow: @escaping () -> Void) { self.openWindow = openWindow }

    /// Activates the app and makes the main window visible and key, re-opening it if it was closed.
    func show() {
        NSApp.activate()
        // `activate()` is cooperative since macOS 14: with another app frontmost the system may
        // decline it, and the window stays behind. A Launch Services open of this same bundle with
        // `activates` is the request it does honour.
        if !NSApp.isActive {
            let configuration = NSWorkspace.OpenConfiguration()
            configuration.activates = true
            NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL, configuration: configuration)
        }
        if let window, window.isVisible || window.isMiniaturized {
            if window.isMiniaturized { window.deminiaturize(nil) }
            window.makeKeyAndOrderFront(nil)
        } else {
            openWindow?()
        }
    }
}

/// Feeds `MainWindowPresenter` the two things only a view can see: the scene's `openWindow` action
/// and the hosting `NSWindow`.
struct MainWindowCapture: ViewModifier {
    let presenter: MainWindowPresenter
    @Environment(\.openWindow) private var openWindow

    func body(content: Content) -> some View {
        content
            .background(WindowReader { presenter.attach(window: $0) })
            .task { presenter.attach(openWindow: { openWindow(id: "main") }) }
    }
}

/// Reports the `NSWindow` a view is mounted in.
struct WindowReader: NSViewRepresentable {
    let onChange: (NSWindow?) -> Void

    func makeNSView(context: Context) -> NSView { ReportingView(onChange: onChange) }
    func updateNSView(_ nsView: NSView, context: Context) {}

    private final class ReportingView: NSView {
        let onChange: (NSWindow?) -> Void
        init(onChange: @escaping (NSWindow?) -> Void) {
            self.onChange = onChange
            super.init(frame: .zero)
        }
        required init?(coder: NSCoder) { fatalError("not used") }
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            onChange(window)
        }
    }
}
