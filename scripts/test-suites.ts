// The test suites and test names of Sources/Gate425Tests and Sources/Gate425UITests, read from the Swift
// sources. A suite is a type that contains tests: a `@Test` function (Swift Testing) or a parameterless
// `test…` method of an XCTestCase subclass. Types without tests (fixtures, fakes, support) are not suites.
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

export const testModules = ["Gate425Tests", "Gate425UITests"];

export interface Suite {
  module: string;
  name: string; // nested suites are "Outer.Inner"
  tests: string[]; // in file order, files sorted by name
}

/** Swift source with comments removed and string literals emptied, so braces and keywords in them do not count. */
function code(source: string): string {
  let out = "";
  let i = 0;
  const skipString = (hashes: string): void => {
    const multiline = source.startsWith('"""', i);
    const quote = multiline ? '"""' : '"';
    const close = quote + hashes;
    const escape = "\\" + hashes;
    i += quote.length;
    while (i < source.length && !source.startsWith(close, i)) {
      if (source.startsWith(escape + "(", i)) {
        i += escape.length + 1;
        scan(true);
      } else if (source.startsWith(escape, i)) i += escape.length + 1;
      else i += 1;
    }
    i += close.length;
    out += '""';
  };
  // Copies code up to the end of the file, or up to the `)` that closes an interpolation.
  const scan = (interpolation: boolean): void => {
    let parens = 0;
    while (i < source.length) {
      const raw = /^#+(?=")/.exec(source.slice(i, i + 8));
      if (source.startsWith("//", i)) {
        while (i < source.length && source[i] !== "\n") i += 1;
      } else if (source.startsWith("/*", i)) {
        let depth = 0;
        do {
          if (source.startsWith("/*", i)) (depth += 1), (i += 2);
          else if (source.startsWith("*/", i)) (depth -= 1), (i += 2);
          else {
            if (source[i] === "\n") out += "\n";
            i += 1;
          }
        } while (depth > 0 && i < source.length);
      } else if (raw) {
        i += raw[0].length;
        skipString(raw[0]);
      } else if (source[i] === '"') skipString("");
      else {
        const c = source[i++];
        if (interpolation && c === "(") parens += 1;
        if (interpolation && c === ")") {
          if (parens === 0) return;
          parens -= 1;
        }
        if (!interpolation) out += c;
      }
    }
  };
  scan(false);
  return out;
}

interface Type {
  name: string;
  inherits: string[];
  funcs: { name: string; attributed: boolean; noParameters: boolean }[];
}

// `@Test`, a type declaration, a function, or a brace. `class func` / `class var` are members, not types.
const token =
  /@Test\b|\b(struct|class|enum|actor|extension)\s+(?!func\b|var\b|let\b)([A-Za-z_][\w.]*)([^{}]*?)(?=\{)|\bfunc\s+(`[^`]+`|[A-Za-z_]\w*)\s*(?:<[^>()]*>)?\s*\(\s*(\))?|[{}]/g;

function parse(source: string, types: Map<string, Type>, freeTests: string[]): void {
  const stack: (Type | null)[] = []; // one entry per open brace; null for a brace that is not a type body
  let pending: Type | null = null;
  let attributed = false;
  for (const m of code(source).matchAll(token)) {
    const [text, keyword, typeName, rest, funcName, closed] = m;
    const inner = stack.findLast((entry) => entry !== null);
    if (text === "@Test") attributed = true;
    else if (keyword) {
      const name = inner && keyword !== "extension" ? `${inner.name}.${typeName}` : typeName;
      const type: Type = types.get(name) ?? { name, inherits: [], funcs: [] };
      const clause = /^\s*(?:<[^>]*>)?\s*:([\s\S]*)/.exec(rest)?.[1];
      if (clause) type.inherits.push(...clause.split(/\bwhere\b/)[0].split(",").map((part) => part.trim()));
      types.set(name, type);
      pending = type;
    } else if (funcName) {
      const member = stack.at(-1); // only a direct member of a type body; a local function is not a test
      if (member) member.funcs.push({ name: funcName, attributed, noParameters: closed === ")" });
      else if (attributed && stack.length === 0) freeTests.push(funcName);
      attributed = false;
    } else if (text === "{") {
      stack.push(pending);
      pending = null;
    } else stack.pop();
  }
}

/** Every suite of both test modules. Throws on a `@Test` function outside a type: it would be listed nowhere. */
export function loadSuites(root: string): Suite[] {
  return testModules.flatMap((module) => {
    const directory = join(root, "Sources", module);
    const types = new Map<string, Type>();
    for (const file of readdirSync(directory, { recursive: true, encoding: "utf8" }).filter((n) => n.endsWith(".swift")).sort()) {
      const freeTests: string[] = [];
      parse(readFileSync(join(directory, file), "utf8"), types, freeTests);
      if (freeTests.length > 0) {
        throw new Error(`Sources/${module}/${file}: @Test outside a type (${freeTests.join(", ")}). Put it into a suite type.`);
      }
    }
    const isXCTestCase = (name: string): boolean =>
      name === "XCTestCase" || (types.get(name)?.inherits.some(isXCTestCase) ?? false);
    return [...types.values()]
      .map((type) => {
        const xctest = isXCTestCase(type.name);
        const tests = type.funcs
          .filter((f) => f.attributed || (xctest && f.noParameters && f.name.startsWith("test")))
          .map((f) => f.name);
        return { module, name: type.name, tests };
      })
      .filter((suite) => suite.tests.length > 0)
      .sort((a, b) => a.name.localeCompare(b.name, "en"));
  });
}
