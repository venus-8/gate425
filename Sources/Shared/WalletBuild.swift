/// EVM operations are compiled out of the Mac App Store product and its embedded CLI.
enum WalletBuild {
#if GATE425_STORE
    static let enabled = false
#else
    static let enabled = true
#endif
}
