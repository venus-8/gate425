import Foundation

/// The defaults domain the source stores that UI tests drive read and write. Release builds
/// use `.standard`. A DEBUG build launched with `UITestStub.flag` uses a throwaway suite so a
/// UI test never touches the machine's real source list.
enum AppDefaults {
    static var standard: UserDefaults {
#if DEBUG
        if UITestStub.isActive { return UITestStub.defaults }
#endif
        return .standard
    }
}
