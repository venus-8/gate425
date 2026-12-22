#!/usr/bin/env bash
# l10n-check — plain shell + inline Python3, no Xcode build, no network.
# Mac form: single catalog
# Resources/Localizable.xcstrings; Sources/ only (skip CLI + Gate425Tests);
# en source language only (no ru/es/… completeness); no InfoPlist.xcstrings yet;
# no app-specific wrappers. l10n-parity is not wired.
#
# Rules:
#   1. NO BYPASS. Every string literal that reaches a localizing API (Text("…"),
#      Button("…"), Toggle/Section/Picker/Label/… titles, .help/.navigationTitle/
#      .alert/.accessibilityLabel, String(localized: "…"), LocalizedStringKey("…"),
#      LocalizedStringResource("…")) must have a catalog key. Interpolations are
#      compared by shape (every `\(…)` is one placeholder), not by type.
#   2. EN SOURCE. Catalog sourceLanguage is en. An explicit "en" localization,
#      when present, must be state "translated" with a non-empty value. Missing
#      "en" is fine when the key equals the English source (Xcode convention).
#   3. SAME PLACEHOLDERS. An explicit en value uses exactly the format
#      specifiers of the key (as a multiset).
#   4. NOT STALE. A catalog key no source literal asks for fails the check,
#      unless a source file declares it with a `// l10n-key: <key>` comment.
#   5. CANONICAL ORDER. Checked by `make l10n-check` via xcstrings-canonical.swift
#      after this script. Run `make l10n-sort` to fix.
#
# Exit 0 = clean. Exit 1 = at least one FAIL. Full report: .l10n-check.log
# (gitignored). `scripts/l10n-check.sh --missing` lists only missing keys.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

exec python3 - "$@" <<'PY'
import json, os, re, sys

APPS = [
    {"name": "Mac app", "catalog": "Resources/Localizable.xcstrings",
     "sources": "Sources", "extra_calls": []},
]
CATALOG = SOURCES = None
# CLI output is machine-readable (never localized). Tests are off.
SKIP_DIRS = {"CLI", "Gate425Tests"}
# en only (part 1). Translation of other languages is.
LANGS = {}

CALLS = ["Text", "Button", "Toggle", "Section", "Picker", "Label", "TextField", "SecureField",
         "LabeledContent", "Menu", "CommandMenu", "DisclosureGroup", "Link", "GroupBox", "Window",
         "ProgressView", "DatePicker", "TableColumn", "LocalizedStringKey", "LocalizedStringResource",
         "ContentUnavailableView"]
MODIFIERS = ["help", "navigationTitle", "alert", "confirmationDialog", "accessibilityLabel",
             "accessibilityHint", "accessibilityValue"]
CALL_RE = None
MOD_RE = re.compile(r'\.(?:%s)\(\s*(?:prompt:\s*)?' % "|".join(MODIFIERS))
PLACEHOLDER_RE = re.compile(r'\bplaceholder:\s*')
LOCALIZED_RE = re.compile(r'String\(\s*localized:\s*')
KEY_COMMENT_RE = re.compile(r'//\s*l10n-key:\s*(.+?)\s*$', re.M)
SPEC_RE = re.compile(r'%(?:\d+\$)?[-+ #0]*\d*(?:\.\d+)?(?:ll|l|h)?[@dDuUiIfFgGeEsScCxXoOp]')


def read_literal(src, i):
    if src.startswith('"""', i):
        return None
    j = i + 1
    out = []
    while j < len(src):
        c = src[j]
        if c == '\\':
            if src[j + 1] == '(':
                depth, k = 1, j + 2
                while k < len(src) and depth:
                    if src[k] == '"':
                        inner = read_literal(src, k)
                        if inner is None:
                            return None
                        k = inner[1]
                        continue
                    if src[k] == '(':
                        depth += 1
                    elif src[k] == ')':
                        depth -= 1
                    k += 1
                out.append('\x00')
                j = k
                continue
            out.append(src[j:j + 2])
            j += 2
            continue
        if c == '"':
            return "".join(out), j + 1
        if c == '\n':
            return None
        out.append(c)
        j += 1
    return None


def unescape(body):
    body = body.replace('\\"', '"').replace('\\n', '\n').replace('\\t', '\t').replace('\\\\', '\\')
    return body


def shape(key):
    key = key.replace('\x00', '\x01')
    return SPEC_RE.sub('\x01', key)


def first_literals(src, start):
    found = []
    if src[start:start + 1] == '"':
        lit = read_literal(src, start)
        if lit is None:
            return found
        body, end = lit
        rest = src[end:end + 3].lstrip()
        if rest.startswith('+'):
            return found
        found.append(body)
        return found
    depth, j, q = 0, start, None
    while j < len(src):
        c = src[j]
        if c == '"':
            lit = read_literal(src, j)
            if lit is None:
                return []
            j = lit[1]
            continue
        if c in '([{':
            depth += 1
        elif c in ')]}':
            if depth == 0:
                break
            depth -= 1
        elif c == ',' and depth == 0:
            break
        elif c == '?' and depth == 0 and src[j + 1:j + 2] == ' ' and q is None:
            q = j
        j += 1
    if q is not None:
        a = q + 1
        while src[a] in ' \n':
            a += 1
        if src[a] == '"':
            first = read_literal(src, a)
            if first:
                b = first[1]
                while src[b] in ' \n':
                    b += 1
                if src[b] == ':':
                    b += 1
                    while src[b] in ' \n':
                        b += 1
                    if src[b] == '"':
                        second = read_literal(src, b)
                        if second and src[second[1]:j].strip() == '':
                            return [("TERNARY", first[0]), ("TERNARY", second[0])]
    return found


def scan_sources():
    required = {}
    declared = set()
    for root, dirs, files in os.walk(SOURCES):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            if not name.endswith('.swift'):
                continue
            path = os.path.join(root, name)
            src = open(path, encoding='utf-8').read()
            for m in KEY_COMMENT_RE.finditer(src):
                declared.add(shape(m.group(1)))
            starts = []
            for rx in (CALL_RE, MOD_RE, LOCALIZED_RE, PLACEHOLDER_RE):
                for m in rx.finditer(src):
                    starts.append(m.end())
            for s in starts:
                for body in first_literals(src, s):
                    # Both ternary branches are required keys (the ternary itself would fail
                    # String inference), so infra lands without Swift edits.
                    if isinstance(body, tuple):
                        body = body[1]
                    text = unescape(body)
                    if not re.search(r'[A-Za-zА-Яа-я]', text.replace('\x00', '')):
                        continue
                    line = src.count('\n', 0, s) + 1
                    required.setdefault(shape(text), (text.replace('\x00', '%@'), f"{path}:{line}"))
    return required, declared


def configure(app):
    global CATALOG, SOURCES, CALL_RE
    CATALOG, SOURCES = app["catalog"], app["sources"]
    CALL_RE = re.compile(r'(?<![\w.])(?:%s)\(\s*' % "|".join(CALLS + app["extra_calls"]))


def loc_translated(loc):
    if not loc:
        return False
    if "stringUnit" in loc:
        unit = loc["stringUnit"]
        return unit.get("state") == "translated" and bool(unit.get("value", "").strip())
    if "variations" in loc and "plural" in loc["variations"]:
        plural = loc["variations"]["plural"]
        if not plural:
            return False
        return all(
            (u := n.get("stringUnit")) and u.get("state") == "translated" and u.get("value", "").strip()
            for n in plural.values()
        )
    return False


def main():
    only_missing = '--missing' in sys.argv
    log = []
    fails = 0

    def fail(msg):
        nonlocal fails
        fails += 1
        log.append("FAIL " + msg)

    if not os.path.exists(CATALOG):
        return [f"FAIL {CATALOG} does not exist"], 1
    catalog = json.load(open(CATALOG, encoding='utf-8'))
    if catalog.get("sourceLanguage") != "en":
        fail(f"sourceLanguage is {catalog.get('sourceLanguage')!r}, expected 'en'")
    strings = catalog.get("strings", {})
    by_shape = {}
    for key in strings:
        by_shape.setdefault(shape(key), key)

    required, declared = scan_sources()

    for sh, (text, where) in sorted(required.items(), key=lambda kv: kv[1][1]):
        if sh not in by_shape:
            fail(f"no catalog key for {text!r} ({where})")
    if only_missing:
        return log, fails

    for key in strings:
        sh = shape(key)
        if sh not in required and sh not in declared:
            fail(f"catalog key not used by any source literal (stale, or add `// l10n-key:`): {key!r}")

    for key, entry in strings.items():
        locs = entry.get("localizations", {})
        specs = sorted(SPEC_RE.findall(key))
        en = locs.get("en")
        if en is not None:
            if not loc_translated(en):
                fail(f"en not translated for {key!r}")
            else:
                values = []
                if "stringUnit" in en:
                    values.append(en["stringUnit"].get("value", ""))
                else:
                    for node in en.get("variations", {}).get("plural", {}).values():
                        values.append(node.get("stringUnit", {}).get("value", ""))
                is_plural = "variations" in en
                for value in values:
                    got = sorted(SPEC_RE.findall(value))
                    if is_plural:
                        got = [g for g in got if g not in ('%lld', '%d')]
                        want = [s for s in specs if s not in ('%lld', '%d')]
                    else:
                        want = specs
                    if got != want:
                        fail(f"en placeholders {got} differ from {want} in {key!r}")

    log.append(
        f"keys in catalog: {len(strings)}; literals required by sources: {len(required)}; failures: {fails}"
    )
    return log, fails


status, all_log = 0, []
for app in APPS:
    configure(app)
    log, fails = main()
    status |= 1 if fails else 0
    all_log += [f"[{app['name']}] {line}" for line in log]
if "--missing" in sys.argv:
    for line in all_log:
        print(line)
    sys.exit(status)
open(".l10n-check.log", "w", encoding="utf-8").write("\n".join(all_log) + "\n")
for line in all_log[:60]:
    print(line)
if len(all_log) > 60:
    print(f"... ({len(all_log) - 60} more lines in .l10n-check.log)")
print("l10n-check: " + ("FAILED" if status else "ok"))
sys.exit(status)
PY
