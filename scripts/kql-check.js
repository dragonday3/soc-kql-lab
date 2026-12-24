// Offline check: every query in queries/rules/, queries/cases/, queries/hands-on/ and docs/runbook.md parses and binds with Microsoft's own KQL parser. No cluster, no sign-in.
//   npm install --no-save --ignore-scripts @kusto/language-service-next@12.4.1
//   node scripts/kql-check.js
const fs = require("fs"), path = require("path");
require("@kusto/language-service-next/bridge.min.js");
require("@kusto/language-service-next/Kusto.Language.Bridge.min.js");
const L = global.Kusto.Language, S = L.Symbols;

const root = path.join(__dirname, "..");
const schema = fs.readFileSync(path.join(root, "PREREG.md"), "utf8").match(/\.create table HeldOut (\([^)]+\))/)[1];
const globalsFor = name => L.GlobalState.Default.WithDatabase(new S.DatabaseSymbol.ctor("soclab", [S.TableSymbol.From(schema).WithName(name)]));

function problems(text, table = "HeldOut") {
  const d = L.KustoCode.ParseAndAnalyze(text, globalsFor(table)).GetDiagnostics(), out = [];
  for (let i = 0; i < d.Count; i++) if (d.getItem(i).Severity === "Error") out.push(d.getItem(i).Message);
  return out;
}
// The check has to be able to pass and to fail.
if (problems("HeldOut | where EventID == 1 | summarize count() by FileId").length) throw new Error("the parser refused a correct query");
for (const bad of ["HeldOut | where (", "HeldOut | where Missing == 1", "CaseEvents | count"])
  if (!problems(bad).length) throw new Error("the parser accepted a broken query: " + bad);

let failed = 0;
// Each folder sees only its own table, so a case query that names HeldOut fails here.
for (const [folder, table] of [["rules", "HeldOut"], ["cases", "CaseEvents"]]) {
  const dir = path.join(root, "queries", folder);
  const files = fs.readdirSync(dir, { recursive: true }).filter(f => f.endsWith(".kql"));
  let bad = files.length ? 0 : 1;
  for (const f of files) {
    const p = problems(fs.readFileSync(path.join(dir, f), "utf8"), table);
    if (p.length) { bad++; console.log(f + ": " + p.join("; ")); }
  }
  failed += bad;
  console.log(`${folder}: ${files.length - (files.length ? bad : 0)}/${files.length} queries parse and bind`);
}
// The practice queries in the runbook, and hands-on queries as soon as there are any.
const own = path.join(root, "queries", "hands-on");
const texts = [...fs.readFileSync(path.join(root, "docs", "runbook.md"), "utf8").matchAll(/```kql\r?\n([\s\S]*?)```/g)].map((m, n) => ["runbook query " + (n + 1), m[1]]);
if (!texts.length) throw new Error("no queries found in the runbook");
if (fs.existsSync(own)) for (const f of fs.readdirSync(own, { recursive: true }).filter(f => f.endsWith(".kql"))) texts.push([f, fs.readFileSync(path.join(own, f), "utf8")]);
const wrong = texts.map(([name, text]) => [name, problems(text, "CaseEvents")]).filter(([, p]) => p.length);
for (const [name, p] of wrong) console.log(name + ": " + p.join("; "));
failed += wrong.length;
console.log(`runbook and hands-on: ${texts.length - wrong.length}/${texts.length} queries parse and bind`);
process.exit(failed ? 1 : 0);
