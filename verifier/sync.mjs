// SPDX-License-Identifier: Apache-2.0
// Keep the release file usable directly via file:// without a build or network.
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";

const file = name => new URL("../" + name, import.meta.url);
const read = name => readFileSync(file(name), "utf8");
const relativePath = "verifier/verifier.html";
const { version } = JSON.parse(read("package.json"));
const start = "// BEGIN INLINE BUDGET POLICY";
const end = "// END INLINE BUDGET POLICY";
const source = read("sacp/budget.mjs").replace(/^export /gm, "").trimEnd();
const html = read(relativePath);
if (html.split(start).length !== 2 || html.split(end).length !== 2) throw new Error("policy markers");
const rendered = html.slice(0, html.indexOf(start)) + start + "\n" + source + "\n" +
  html.slice(html.indexOf(end));
const info = JSON.stringify({
  version, relativePath, byteSize: Buffer.byteLength(rendered),
  sha256: createHash("sha256").update(rendered).digest("hex")
}, null, 2) + "\n";
if (process.argv.includes("--write")) {
  writeFileSync(file(relativePath), rendered);
  writeFileSync(file("evidence/verifier.json"), info);
} else if (html !== rendered || read("evidence/verifier.json") !== info) {
  throw new Error("stale offline verifier or receipt, run node verifier/sync.mjs --write");
}
