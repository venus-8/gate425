import Foundation
import Testing
@testable import Gate425

extension BackupServiceTests {
    @Test func checksumAndPersistence() throws {
        let defaults = try #require(UserDefaults(suiteName: UUID().uuidString))
        let metadata = BackupExportMetadata(file: Data("abc".utf8), date: Date(timeIntervalSince1970: 123))
        #expect(metadata.sha256 == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        #expect(metadata.displayChecksum == "sha256:ba7816bf8f01")
        #expect(BackupExportMetadata.load(defaults: defaults) == nil)
        metadata.save(defaults: defaults)
        #expect(BackupExportMetadata.load(defaults: defaults) == metadata)
    }
}
