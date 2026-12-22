// Render feature.md (Russian): the feature table from the CUE catalog features/features.cue, and per feature
// what is checked, with the test names read from the test sources (scripts/test-suites.ts).
// `bun scripts/render-features.ts` writes it; `--check` only compares. Run from anywhere.
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { loadSuites, type Suite } from "./test-suites";

export interface Check {
  kind: "automated" | "manual";
  expect: string;
  target?: string; // <module>/<suite>
  match?: string; // regexp over test names: this part of the suite only
}

export interface Feature {
  id: string;
  name: string;
  description: string;
  entryPoints: string[];
  checks: Check[];
}

export const root = resolve(import.meta.dir, "..");
export const catalogPath = resolve(root, "features/features.cue");
export const documentPath = resolve(root, "feature.md");

/** `cue export` of the `features` list. Exits the process with cue's status when the catalog is invalid. */
export function loadFeatures(): Feature[] {
  const result = Bun.spawnSync(["cue", "export", "features/features.cue", "-e", "features"], {
    cwd: root,
    stderr: "inherit",
  });
  if (result.exitCode !== 0) process.exit(result.exitCode);
  return JSON.parse(result.stdout.toString());
}

/**
 * Which tests each automated check lists. A check with `match` takes the matching tests of its suite; the
 * check without `match` takes the rest. `problems` is empty when every test is listed exactly once.
 */
export function assignTests(features: Feature[], suites: Suite[]): { tests: Map<Check, string[]>; problems: string[] } {
  const tests = new Map<Check, string[]>();
  const problems: string[] = [];
  const checksOf = new Map<string, { feature: string; check: Check }[]>();
  for (const feature of features) {
    for (const check of feature.checks) {
      if (check.kind !== "automated" || !check.target) continue;
      checksOf.set(check.target, [...(checksOf.get(check.target) ?? []), { feature: feature.id, check }]);
    }
  }
  const known = new Set(suites.map((suite) => `${suite.module}/${suite.name}`));
  for (const [target, entries] of checksOf) {
    if (!known.has(target)) {
      for (const { feature } of entries) problems.push(`feature "${feature}": check target "${target}" is not a test suite.`);
    }
  }
  for (const suite of suites) {
    const target = `${suite.module}/${suite.name}`;
    const entries = checksOf.get(target) ?? [];
    if (entries.length === 0) {
      problems.push(`test suite "${target}" is mapped to no feature. Add an automated check for it in features/features.cue.`);
      continue;
    }
    const claimed = new Set<string>();
    for (const { feature, check } of entries) {
      if (!check.match) continue;
      const pattern = new RegExp(check.match);
      const matching = suite.tests.filter((name) => pattern.test(name));
      if (matching.length === 0) problems.push(`feature "${feature}": match "${check.match}" selects no test of "${target}".`);
      const twice = matching.filter((name) => claimed.has(name));
      if (twice.length > 0) problems.push(`feature "${feature}": "${target}" tests claimed by two checks: ${twice.join(", ")}.`);
      for (const name of matching) claimed.add(name);
      tests.set(check, matching);
    }
    const rest = suite.tests.filter((name) => !claimed.has(name));
    const whole = entries.filter(({ check }) => !check.match);
    if (whole.length > 1) problems.push(`"${target}" has ${whole.length} checks without match; keep one.`);
    if (whole.length === 0 && rest.length > 0) {
      problems.push(`"${target}": tests listed under no feature: ${rest.join(", ")}. Add a check without match, or widen one.`);
    }
    if (whole.length > 0) {
      if (rest.length === 0) problems.push(`feature "${whole[0].feature}": the check of "${target}" without match has no tests left.`);
      tests.set(whole[0].check, rest);
    }
  }
  return { tests, problems };
}

export function renderDocument(features: Feature[], tests: Map<Check, string[]>): string {
  const escapeCell = (value: string) => value.replaceAll("|", "\\|");
  const lines = [
    "# Что умеет Gate425",
    "",
    "Файл создаёт `make features` из [каталога CUE](features/features.cue) и файлов тестов, руками его не правят.",
    "Имена тестов взяты из кода. Это список того, что проверяется, а не результат прогона.",
    "",
    "| Фича | Что делает | Где найти |",
    "| --- | --- | --- |",
    ...features.map((feature) => {
      const entryPoints = feature.entryPoints.map((entry) => `\`${entry}\``).join(", ");
      return `| ${escapeCell(feature.name)} | ${escapeCell(feature.description)} | ${escapeCell(entryPoints)} |`;
    }),
  ];
  for (const feature of features) {
    lines.push("", `## ${feature.name}`);
    for (const check of feature.checks) {
      if (check.kind !== "automated" || !check.target) continue;
      const [module, suite] = check.target.split("/");
      const label = module.endsWith("UITests") ? `\`${suite}\` (UI)` : `\`${suite}\``;
      lines.push("", `**${label}** — ${check.expect}`, "", ...(tests.get(check) ?? []).map((name) => `- \`${name}\``));
    }
    const manual = feature.checks.filter((check) => check.kind === "manual");
    if (manual.length > 0) lines.push("", "**Вручную**", "", ...manual.map((check) => `- ${check.expect}`));
  }
  return `${lines.join("\n")}\n`;
}

if (import.meta.main) {
  const features = loadFeatures();
  const markdown = renderDocument(features, assignTests(features, loadSuites(root)).tests);
  if (process.argv.includes("--check")) {
    if (readFileSync(documentPath, "utf8") !== markdown) {
      console.error("feature.md is out of sync. Run make features.");
      process.exitCode = 1;
    }
  } else {
    writeFileSync(documentPath, markdown);
  }
}
