// Offline check: every query in queries/rules/ parses and binds with Microsoft's own KQL parser. No cluster, no sign-in.
//   npm install --no-save --ignore-scripts @kusto/language-service-next@12.4.1
//   node scripts/kql-check.js
const fs = require("fs"), path = require("path");
require("@kusto/language-service-next/bridge.min.js");
require("@kusto/language-service-next/Kusto.Language.Bridge.min.js");
const L = global.Kusto.Language, S = L.Symbols;

const root = path.join(__dirname, "..");
const schema = fs.readFileSync(path.join(root, "PREREG.md"), "utf8").match(/\.create table HeldOut (\([^)]+\))/)[1];
const table = S.TableSymbol.From(schema).WithName("HeldOut");
const db = new S.DatabaseSymbol.ctor("soclab", [table]);
const globals = L.GlobalState.Default.WithDatabase(db);

function problems(text) {
  const d = L.KustoCode.ParseAndAnalyze(text, globals).GetDiagnostics(), out = [];
  for (let i = 0; i < d.Count; i++) if (d.getItem(i).Severity === "Error") out.push(d.getItem(i).Message);
  return out;
}
// The check has to be able to pass and to fail.
if (problems("HeldOut | where EventID == 1 | summarize count() by FileId").length) throw new Error("the parser refused a correct query");
for (const bad of ["HeldOut | where (", "HeldOut | where Missing == 1"])
  if (!problems(bad).length) throw new Error("the parser accepted a broken query: " + bad);

const dir = path.join(root, "queries", "rules");
let failed = 0;
const files = fs.readdirSync(dir).filter(f => f.endsWith(".kql"));
for (const f of files) {
  const p = problems(fs.readFileSync(path.join(dir, f), "utf8"));
  if (p.length) { failed++; console.log(f + ": " + p.join("; ")); }
}
console.log(`${files.length - failed}/${files.length} queries parse and bind`);
process.exit(failed || !files.length ? 1 : 0);
