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

// The closing desk's daily control sheet is separate from clearing verification.
const control = {batch:"11-30", origins:["Bank A","Branch","Credit Union B"], format:"RSA-PSS-SHA256", reply:411};
const closing = rows.filter(e => e.kind === "close" && e.batch === control.batch);
const entry = closing[0];
const assembled = closing.length === 1 && entry.format === control.format
  && control.origins.every(k => Number.isInteger(entry.inputs[k]));
const verified = assembled && rows.filter(e => e.kind === "clearing" && e.receipt === entry.receipt).length === 1;
const reports = rows.filter(e => e.kind === "report" && e.batch === control.batch);
const matched = verified && reports.length === 1 && reports[0].reply === control.reply;
console.log(JSON.stringify({journalSha256,batch:control.batch,assembled,verified,
  reportingReceipt:matched ? reports[0].reply : null, reportsReceived:reports.length}));
