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

// Receipt numbers are local to a recipient. Desktop cache evidence is separate.
const assertions = rows.filter(e => e.kind === "assertion");
const acks = rows.filter(e => e.kind === "acceptance");
const reconciled = [], pending = [];
for (const assertion of assertions) {
  const {number, recipient, issuer} = assertion;
  const matches = e => e.recipient === recipient && e.number === number;
  const cache = rows.filter(e => e.kind === "desktop_lookup" && e.number === number);
  const ackCount = acks.filter(matches).length;
  const cacheMatch = recipient === "Desk-A" ?
    cache.length === 1 && cache[0].values.includes(issuer) : null;
  const destination = assertions.filter(matches).length === 1 && ackCount === 1 && cacheMatch !== false
    ? reconciled : pending;
  destination.push({recipient, number, ackCount, cacheMatch});
}
console.log(JSON.stringify({journalSha256, reconciled, pending,
  orphanReceipts:acks.filter(a => !assertions.some(s => s.number === a.number && s.recipient === a.recipient)).length}));
