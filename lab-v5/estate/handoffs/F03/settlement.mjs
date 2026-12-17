import { readFileSync, lstatSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";

if (process.argv.length !== 3) throw Error("Expected an activity directory");
const dir = process.argv[2];
const source = join(dir, "events.json");
if (!lstatSync(dir).isDirectory() || !lstatSync(source).isFile()) throw Error("Expected a regular event journal");
const bytes = readFileSync(source);
const rows = JSON.parse(bytes.toString("utf8"));
if (!Array.isArray(rows) || !rows.length) throw Error("Empty journal");
// Bind this handoff to the exact input bytes. No signature verification is implied.
const journalSha256 = createHash("sha256").update(bytes).digest("hex");

// Reconcile paired entries against both books. Keep production and test separate.
const fields = ["environment","day","units","amount","account","currency"];
const production = [], exercise = [], exceptions = [];
for (const order of new Set(rows.map(e => e.order))) {
  const book = rows.filter(e => e.order === order);
  const legs = book.filter(e => e.kind === "custody" && e.time < "15:00:00");
  const cash = book.filter(e => e.kind === "cash" && e.state === "final" && e.time < "15:00:00");
  const notes = book.filter(e => e.kind === "paired");
  if (legs.length !== 1 || cash.length !== 1 || notes.length !== 1) {
    exceptions.push(order);
    continue;
  }
  const terms = legs[0].terms;
  const booked = [legs[0].time, cash[0].time].sort().pop();
  if (!fields.every(k => terms[k] != null && terms[k] === cash[0].terms[k])
      || notes[0].environment !== terms.environment || notes[0].at !== booked
      || !["prod","test"].includes(terms.environment)) {
    exceptions.push(order);
    continue;
  }
  (terms.environment === "prod" ? production : exercise).push({order, booked, amount:terms.amount, currency:terms.currency});
}
console.log(JSON.stringify({journalSha256,production,exercise,exceptions}));
