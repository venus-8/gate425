import Foundation
import UniformTypeIdentifiers

/// The `.gate425backup` file on disk. Only the ciphertext is ever written.
enum BackupFile {
    static let fileExtension = "gate425backup"

    static var contentType: UTType {
        UTType(filenameExtension: fileExtension, conformingTo: .data) ?? .data
    }

    static func defaultName(on date: Date, timeZone: TimeZone = .current) -> String {
        let day = date.formatted(Date.ISO8601FormatStyle(timeZone: timeZone).year().month().day())
        return "gate425-\(day).\(fileExtension)"
    }

    /// Atomic, then owner-only. The mode is best effort: the destination may not keep it.
    static func write(_ data: Data, to url: URL) throws {
        try data.write(to: url, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    /// Refuses, before any key is asked for, a file that is not a backup.
    static func read(from url: URL) throws -> Data {
        let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
        guard size <= BackupCrypto.maximumFileBytes else { throw BackupError.notABackup }
        let data = try Data(contentsOf: url)
        try BackupCrypto.checkHeader(data)
        return data
    }
}
