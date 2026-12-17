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

// Match the signer's audit trail. A logged completion grants no payment authority.
const requests = rows.filter(e => e.kind === "request");
const completions = rows.filter(e => e.kind === "signature_log");
const same = (x,y) => x.ref === y.ref && x.caller === y.caller && x.identity === y.identity && x.at === y.at;
const archiveIndex = [], unresolved = [];
for (const request of requests) {
  const logs = completions.filter(e => same(e,request));
  const {caller,ref,identity} = request;
  if (logs.length === 1 && logs[0].mechanism && requests.filter(e => same(e,request)).length === 1) {
    archiveIndex.push({caller,ref,identity,mechanism:logs[0].mechanism});
  } else {
    unresolved.push({caller,ref});
  }
}
const priorReads = rows.filter(e => e.kind === "archive_read").map(e => e.identity);
console.log(JSON.stringify({journalSha256,archiveIndex,unresolved,priorReads,
  unmatchedLogs:completions.filter(e => !requests.some(r => same(r,e))).length}));
