// xcstrings-canonical — keep every .xcstrings catalog byte-identical to what
// Xcode.app writes. Xcode re-serialises a catalog on every build with
// each object's keys in `localizedStandardCompare` order (numeric-aware:
// "3 months" < "12 months"); a catalog committed in any
// other order is rewritten wholesale (thousands of lines) by the next build,
// which then shows up as a spurious local modification. Verified 2026-09-29:
// re-serialising an Xcode-written Localizable.xcstrings with this script
// reproduces it byte for byte.
//
//   swift scripts/xcstrings-canonical.swift --check <file>...   exit 1 if any file is not canonical
//   swift scripts/xcstrings-canonical.swift --write <file>...   rewrite files in canonical form
//   swift scripts/xcstrings-canonical.swift --filter            stdin -> stdout (git clean filter)
// --filter exists so `make setup` can install filter.xcstrings.clean.
import Foundation

func esc(_ s: String) -> String {
  var o = "\""
  for u in s.unicodeScalars {
    switch u {
    case "\"": o += "\\\""
    case "\\": o += "\\\\"
    case "\n": o += "\\n"
    case "\r": o += "\\r"
    case "\t": o += "\\t"
    default:
      if u.value < 0x20 { o += String(format: "\\u%04x", u.value) } else { o.unicodeScalars.append(u) }
    }
  }
  return o + "\""
}

func ser(_ v: Any, _ ind: Int) -> String {
  let pad = String(repeating: "  ", count: ind)
  if let d = v as? [String: Any] {
    if d.isEmpty { return "{\n\n\(pad)}" }
    let ks = d.keys.sorted { $0.localizedStandardCompare($1) == .orderedAscending }
    return "{\n" + ks.map { "\(pad)  \(esc($0)) : \(ser(d[$0]!, ind + 1))" }.joined(separator: ",\n") + "\n\(pad)}"
  }
  if let a = v as? [Any] { return a.isEmpty ? "[\n\n\(pad)]" : "[\n" + a.map { "\(pad)  " + ser($0, ind + 1) }.joined(separator: ",\n") + "\n\(pad)]" }
  if let s = v as? String { return esc(s) }
  if let n = v as? NSNumber { return CFGetTypeID(n) == CFBooleanGetTypeID() ? (n.boolValue ? "true" : "false") : n.stringValue }
  return "null"
}

func canonical(_ data: Data) throws -> String {
    let obj = try JSONSerialization.jsonObject(with: data)
    return ser(obj, 0) + (data.last == 0x0a ? "\n" : "")
}

let args = Array(CommandLine.arguments.dropFirst())
guard let mode = args.first, ["--check", "--write", "--filter"].contains(mode) else {
    FileHandle.standardError.write(Data("usage: xcstrings-canonical.swift --check|--write <file>... | --filter\n".utf8))
    exit(2)
}
if mode == "--filter" {
    let data = FileHandle.standardInput.readDataToEndOfFile()
    let out = try canonical(data)
    if let bytes = out.data(using: .utf8) {
        FileHandle.standardOutput.write(bytes)
    }
    exit(0)
}
guard args.count > 1 else {
    FileHandle.standardError.write(Data("usage: xcstrings-canonical.swift --check|--write <file>...\n".utf8))
    exit(2)
}
var bad = 0
for path in args.dropFirst() {
    let data = try Data(contentsOf: URL(fileURLWithPath: path))
    let out = try canonical(data)
    guard out != String(data: data, encoding: .utf8) else { continue }
    if mode == "--write" {
        try out.write(toFile: path, atomically: true, encoding: .utf8)
        print("xcstrings-canonical: rewrote \(path)")
    } else {
        print("xcstrings-canonical: \(path) is not in Xcode's order — run `make l10n-sort`")
        bad += 1
    }
}
exit(bad == 0 ? 0 : 1)
