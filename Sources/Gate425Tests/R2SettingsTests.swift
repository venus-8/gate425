import Foundation
import Testing
@testable import Gate425

struct R2FormModelTests {
    @Test func addNeedsNameKeyIdAndSecretButNotAToken() {
        var model = R2FormModel()
        #expect(!model.canSubmitAdd)
        model.alias = "profile_aaa"
        model.accessKeyId = "  AKIAEXAMPLE "
        #expect(!model.canSubmitAdd)
        model.secretAccessKey = "s"
        #expect(model.canSubmitAdd)
        #expect(model.addSessionToken == nil)
        model.alias = "   "
        #expect(!model.canSubmitAdd)
    }

    @Test func addSessionTokenIsTrimmedAndBlankIsNil() {
        var model = R2FormModel()
        model.sessionToken = "  tok\n"
        #expect(model.addSessionToken == "tok")
        model.sessionToken = "  \n"
        #expect(model.addSessionToken == nil)
    }

    @Test func editFormPrefillsNameAndKeyIdButNeverSecretOrToken() {
        let model = R2FormModel(alias: "n", loadedAccessKeyId: "AKIA1")
        #expect(model.alias == "n" && model.accessKeyId == "AKIA1")
        #expect(model.secretAccessKey.isEmpty && model.sessionToken.isEmpty)
        #expect(model.canSubmitEdit)
        #expect(!model.hasNewSecret)
        let renameOnly = R2FormModel(alias: "n")
        #expect(renameOnly.hasAlias && renameOnly.accessKeyId.isEmpty)
    }

    @Test func untouchedEditKeepsEverything() {
        let model = R2FormModel(alias: "n", loadedAccessKeyId: "AKIA1")
        #expect(model.accessKeyIdEdit == nil)
        #expect(!model.hasNewSecret)
        #expect(model.sessionTokenEdit == .keep)
    }

    @Test func changedKeyIdIsTrimmedAndSentOnlyWhenDifferent() {
        var model = R2FormModel(alias: "n", loadedAccessKeyId: "AKIA1")
        model.accessKeyId = " AKIA2 "
        #expect(model.accessKeyIdEdit == "AKIA2")
        model.accessKeyId = "AKIA1 "
        #expect(model.accessKeyIdEdit == nil)
        model.accessKeyId = "   "
        #expect(model.accessKeyIdEdit == nil)
        #expect(!model.canSubmitEdit)
    }

    @Test func sessionTokenEditKeepSetClear() {
        var model = R2FormModel(alias: "n", loadedAccessKeyId: "AKIA1")
        model.sessionToken = " new "
        #expect(model.sessionTokenEdit == .set("new"))
        model.clearSessionToken = true
        // Clear wins over a typed token.
        #expect(model.sessionTokenEdit == .clear)
        model.clearSessionToken = false
        model.sessionToken = "  "
        #expect(model.sessionTokenEdit == .keep)
    }

    @Test func wipeTypedDropsSecretAndTokenOnly() {
        var model = R2FormModel(alias: "n", loadedAccessKeyId: "AKIA1")
        model.secretAccessKey = "secret"
        model.sessionToken = "token"
        model.wipeTyped()
        #expect(model.secretAccessKey.isEmpty && model.sessionToken.isEmpty)
        #expect(model.alias == "n" && model.accessKeyId == "AKIA1")
    }
}

struct R2SettingsFormattingTests {
    private let id = UUID(uuidString: "7F3A9C12-0000-4000-8000-000000000001")!

    private func record(accessKeyId: String?) -> R2ProfileRecord {
        R2ProfileRecord(
            id: id,
            alias: "profile_aaa",
            keychainAccount: R2ProfileRecord.keychainAccount(for: id),
            importedAt: Date(),
            accessKeyId: accessKeyId
        )
    }

    @Test func subtitleShowsUidAndAccessKeyIdOrADash() {
        #expect(
            R2SettingsFormatting.subtitle(record(accessKeyId: "AKIAEXAMPLE"))
                == "UID: aws_7f3a9c · AKIAEXAMPLE"
        )
        #expect(R2SettingsFormatting.subtitle(record(accessKeyId: nil)) == "UID: aws_7f3a9c · —")
    }

    @Test func copiedLines() {
        #expect(R2SettingsFormatting.copiedLine(.name) == "Copied name.")
        #expect(R2SettingsFormatting.copiedLine(.uid) == "Copied UID.")
        #expect(R2SettingsFormatting.copiedLine(.accessKeyId) == "Copied access key id.")
    }

    @Test func checkLine() {
        #expect(R2SettingsFormatting.checkOKLine(name: "p", accessKeyId: "AKIA1") == "p: OK · AKIA1")
    }

    @Test func addFlowStartsOnAWSForTheAWSFilter() {
        #expect(AddSourceKind(filter: .aws) == .aws)
    }

    @Test func errorSentencesNameTheProblemAndNeverAValue() {
        #expect(
            R2SettingsFormatting.errorSentence(R2Credential.ValidationError.emptyAccessKeyId)
                == "The access key id is empty."
        )
        #expect(R2SettingsFormatting.errorSentence(VaultError.cancelled) == "Touch ID was cancelled.")
        #expect(
            R2SettingsFormatting.errorSentence(VaultError.noBiometry)
                == "This Mac has no Touch ID available."
        )
        #expect(
            R2SettingsFormatting.errorSentence(VaultError.notConfigured)
                == "That AWS profile is no longer in the list."
        )
        #expect(
            R2SettingsFormatting.errorSentence(CocoaError(.fileReadUnknown))
                == "The AWS profile could not be read or written."
        )
    }
}
