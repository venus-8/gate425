// features-check: the feature catalog features/features.cue must cover the code, and say true things about it.
// Fails (exit 1, every gap named) when:
//   (a) `cue vet` of the catalog fails;
//   (b) an MCP tool the server exposes is not an entryPoints value of any feature;
//   (c) a `gate425` CLI subcommand is not an entryPoints value `gate425 <command>` of any feature;
//   (d) a test suite is mapped to no feature, a test is listed by no check or by two, an `automated` check
//       target is not a suite, or its `match` selects nothing;
//   (e) feature.md differs from a fresh render of the catalog and the test files;
//   (f) an entryPoints value shaped like a tool (`snake_case`) or a CLI command (`gate425 <command>`)
//       names something the source does not have.
// Sources parsed, relative to this folder:
//   MCP tools    Sources/Shared/Gate425MCP.swift   every `tool("<name>", ...)` in `Gate425MCPTools.definitions`
//   CLI commands Sources/CLI/main.swift            `arguments.first == "<cmd>"`, `arguments == ["<cmd>"]`, the `[...].contains(command)` list
//                Sources/Shared/VersionLine.swift  `gate425 <cmd>` lines of the usage text (both #if branches)
//   Tests        Sources/Gate425Tests, Sources/Gate425UITests   scripts/test-suites.ts
// Explicitly exempt from (c): `--version`, `--help`, `-h` (flags, not subcommands). `mcp` is not exempt:
// the catalog covers it as `gate425 mcp`.
// No Xcode, no network. Needs `cue` and `bun`.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { assignTests, documentPath, loadFeatures, renderDocument, root } from "./render-features";
import { loadSuites } from "./test-suites";

const failures: string[] = [];
const fail = (message: string) => failures.push(message);

const read = (relative: string): string => {
  try {
    return readFileSync(join(root, relative), "utf8");
  } catch {
    fail(`${relative}: cannot read. The source layout changed; update scripts/features-check.ts.`);
    return "";
  }
};

// (a)
const vet = Bun.spawnSync(["cue", "vet", "-c", "features/features.cue"], { cwd: root, stderr: "pipe", stdout: "pipe" });
if (vet.exitCode !== 0) {
  fail(`(a) cue vet features/features.cue failed:\n${vet.stderr.toString().trim()}`);
  report();
}

const features = loadFeatures();
const entryOwner = new Map<string, (typeof features)[number]>();
for (const feature of features) for (const entry of feature.entryPoints) entryOwner.set(entry, feature);

// (b) MCP tools
const mcpSource = read("Sources/Shared/Gate425MCP.swift");
const start = mcpSource.indexOf("static func definitions(");
const tail = mcpSource.slice(start + 1);
const endRelative = tail.search(/\n {4}(?:private )?static func /);
const definitions = start < 0 ? "" : mcpSource.slice(start, endRelative < 0 ? undefined : start + 1 + endRelative);
const tools: { name: string }[] = [];
for (const match of definitions.matchAll(/\btool\(\s*"([a-z][a-z0-9_]*)"/g)) tools.push({ name: match[1] });
if (tools.length === 0) fail("(b) no MCP tools found in Gate425MCPTools.definitions (Sources/Shared/Gate425MCP.swift). The layout changed; update scripts/features-check.ts.");
for (const tool of tools) {
  const owner = entryOwner.get(tool.name);
  if (!owner) {
    fail(`(b) MCP tool "${tool.name}" is not an entryPoints value of any feature in features/features.cue. Add it to a feature.`);
  }
}

// (c) CLI subcommands
const commands = new Set<string>();
const main = read("Sources/CLI/main.swift");
for (const m of main.matchAll(/arguments\.first == "([a-z][a-z0-9-]*)"/g)) commands.add(m[1]);
for (const m of main.matchAll(/arguments == \["([a-z][a-z0-9-]*)"\]/g)) commands.add(m[1]);
for (const m of main.matchAll(/\[((?:\s*"[a-z][a-z0-9-]*",?)+)\s*\]\.contains\(command\)/g)) {
  for (const name of m[1].matchAll(/"([a-z][a-z0-9-]*)"/g)) commands.add(name[1]);
}
const usage = read("Sources/Shared/VersionLine.swift");
for (const m of usage.matchAll(/^\s*(?:usage: )?gate425 ([a-z][a-z0-9-]*)/gm)) commands.add(m[1]);
if (commands.size === 0) fail("(c) no CLI commands found in Sources/CLI/main.swift. The layout changed; update scripts/features-check.ts.");
for (const command of [...commands].sort()) {
  if (!entryOwner.has(`gate425 ${command}`)) {
    fail(`(c) CLI command "gate425 ${command}" is not an entryPoints value ("gate425 ${command}") of any feature in features/features.cue. Add it to a feature.`);
  }
}

// (f) stale entry points
const toolNames = new Set(tools.map((tool) => tool.name));
for (const [entry, feature] of entryOwner) {
  const cli = /^gate425 ([a-z][a-z0-9-]*)$/.exec(entry);
  if (cli && !commands.has(cli[1])) fail(`(f) feature "${feature.id}": entry point "${entry}" is not a gate425 CLI command in the source.`);
  if (/^[a-z]+(_[a-z]+)+$/.test(entry) && !toolNames.has(entry)) fail(`(f) feature "${feature.id}": entry point "${entry}" is not an MCP tool in the source.`);
}

// (d) every test listed exactly once, every target a suite
let listed = { suites: 0, tests: 0 };
let assigned: ReturnType<typeof assignTests> | undefined;
try {
  const suites = loadSuites(root);
  listed = { suites: suites.length, tests: suites.reduce((n, s) => n + s.tests.length, 0) };
  if (suites.length === 0) fail("(d) no test suites found in Sources/. The layout changed; update scripts/test-suites.ts.");
  assigned = assignTests(features, suites);
  for (const problem of assigned.problems) fail(`(d) ${problem}`);
} catch (error) {
  fail(`(d) ${(error as Error).message}`);
}

// (e) rendered document
if (assigned && (!existsSync(documentPath) || readFileSync(documentPath, "utf8") !== renderDocument(features, assigned.tests))) {
  fail("(e) feature.md differs from a fresh render of the catalog and the test files. Run make features.");
}

report();

function report(): never {
  if (failures.length > 0) {
    console.error(`features-check: ${failures.length} problem(s)\n`);
    for (const message of failures) console.error(`- ${message}`);
    process.exit(1);
  }
  console.log(`features-check: ok (${features.length} features, ${tools.length} MCP tools, ${commands.size} CLI commands, ${listed.suites} test suites, ${listed.tests} tests)`);
  process.exit(0);
}
