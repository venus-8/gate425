import Foundation
import Testing
@testable import Gate425

struct InfisicalSecretsArgumentsTests {
    @Test func happyPathParsesWireArgs() throws {
        let args: [String: AgentJSON] = [
            "identity": .string(" prod "),
            "items": .array([
                .object([
                    "name": .string("db"),
                    "secret_name": .string("DATABASE_URL"),
                    "project_id": .string("proj-1"),
                    "environment": .string("prod"),
                    "secret_path": .string("/"),
                ]),
            ]),
        ]
        let parsed = try ValidatedInfisicalSecretsArguments.parse(args)
        #expect(parsed.identity == "prod")
        #expect(parsed.items.count == 1)
        #expect(parsed.items[0].name == "db")
        #expect(parsed.items[0].secretName == "DATABASE_URL")
        #expect(parsed.items[0].projectID == "proj-1")
        #expect(parsed.items[0].environment == "prod")
        #expect(parsed.items[0].secretPath == "/")
    }

    @Test func unknownKeyIsRefused() {
        #expect(throws: AgentCallError.self) {
            try ValidatedInfisicalSecretsArguments.parse([
                "identity": .string("prod"),
                "items": .array([]),
                "extra": .bool(true),
            ])
        }
    }

    @Test func missingFieldIsRefused() {
        #expect(throws: AgentCallError.self) {
            try ValidatedInfisicalSecretsArguments.parse([
                "identity": .string("prod"),
                "items": .array([
                    .object([
                        "name": .string("db"),
                        "secret_name": .string("DATABASE_URL"),
                        "project_id": .string("proj-1"),
                        "environment": .string("prod"),
                    ]),
                ]),
            ])
        }
    }

    @Test func emptyValueIsRefused() {
        #expect(throws: AgentCallError.self) {
            try ValidatedInfisicalSecretsArguments.parse([
                "identity": .string("prod"),
                "items": .array([
                    .object([
                        "name": .string(" "),
                        "secret_name": .string("DATABASE_URL"),
                        "project_id": .string("proj-1"),
                        "environment": .string("prod"),
                        "secret_path": .string("/"),
                    ]),
                ]),
            ])
        }
    }

    @Test func unknownItemKeyIsRefused() {
        #expect(throws: AgentCallError.self) {
            try ValidatedInfisicalSecretsArguments.parse([
                "identity": .string("prod"),
                "items": .array([
                    .object([
                        "name": .string("db"),
                        "secret_name": .string("DATABASE_URL"),
                        "project_id": .string("proj-1"),
                        "environment": .string("prod"),
                        "secret_path": .string("/"),
                        "ttl": .string("1"),
                    ]),
                ]),
            ])
        }
    }

    @Test func requestArrayFromJSONFileShape() throws {
        let data = Data("""
        [
          {
            "name": "kora",
            "secret_name": "KORA_TOKEN",
            "project_id": "abc",
            "environment": "dev",
            "secret_path": "/app"
          }
        ]
        """.utf8)
        let items = try ValidatedInfisicalSecretsArguments.parseRequestArray(from: data)
        #expect(items.count == 1)
        #expect(items[0].name == "kora")
        #expect(items[0].secretPath == "/app")
    }

    @Test func nonArrayRequestFileIsRefused() {
        #expect(throws: AgentCallError.self) {
            try ValidatedInfisicalSecretsArguments.parseRequestArray(from: Data(#"{"name":"x"}"#.utf8))
        }
    }

    @Test func cliFormattingSecretsIsExitZeroShape() throws {
        let result = AgentJSON.object([
            "secrets": .object(["db": .string("s3cret-value")]),
        ])
        let outcome = try #require(InfisicalSecretsCLIFormatting.processResult(result))
        guard case .secrets(let stdout) = outcome else {
            Issue.record("expected secrets")
            return
        }
        #expect(stdout.contains("s3cret-value"))
        #expect(!stdout.contains("missing"))
    }

    @Test func cliFormattingMissingIsNonZeroShapeWithoutValues() throws {
        let result = AgentJSON.object([
            "missing": .array([
                .object([
                    "name": .string("db"),
                    "secret_name": .string("DATABASE_URL"),
                    "project_id": .string("p"),
                    "environment": .string("prod"),
                    "secret_path": .string("/"),
                    "message": .string("empty"),
                ]),
            ]),
        ])
        let outcome = try #require(InfisicalSecretsCLIFormatting.processResult(result))
        guard case .missing(let stdout) = outcome else {
            Issue.record("expected missing")
            return
        }
        #expect(stdout.contains("\"message\":\"empty\""))
        #expect(!stdout.contains("secrets"))
        #expect(!stdout.contains("s3cret"))
    }

    @Test func shellFlagsAcceptStdinAndSh() throws {
        let flags = try InfisicalSecretsCLIFlags.parse([
            "--identity", " pets ",
            "--sh",
            "--request", "-",
        ]).get()
        #expect(flags.identity == "pets")
        #expect(flags.requestPath == "-")
        #expect(flags.shell)
    }

    @Test func shellFlagsStillRequireRequest() {
        guard case .failure(let error) = InfisicalSecretsCLIFlags.parse(["--identity", "pets", "--sh"]) else {
            Issue.record("expected a missing --request")
            return
        }
        #expect(error.message == "--request is required.")
    }

    @Test func shellExportQuotesAndSorts() {
        let rendered = InfisicalSecretsCLIFormatting.shellExports(secretsObject: [
            "CF_DNS_TOKEN": .string("a'b\nc"),
            "ZONE": .string("ok"),
        ])
        #expect(rendered == "export CF_DNS_TOKEN='a'\\''b\nc'\nexport ZONE='ok'")
    }

    @Test func shellExportRefusesANonIdentifier() {
        #expect(InfisicalSecretsCLIFormatting.shellExports(secretsObject: [
            "not-a-name": .string("x"),
        ]) == nil)
        #expect(!InfisicalSecretsCLIFormatting.isShellIdentifier("1TOKEN"))
        #expect(!InfisicalSecretsCLIFormatting.isShellIdentifier("café"))
        #expect(InfisicalSecretsCLIFormatting.isShellIdentifier("CF_DNS_TOKEN"))
    }
}
