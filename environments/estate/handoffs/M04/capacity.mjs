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

// This incoming journal covers one half-hour delivery slot.
const live = new Map(), conflicts = new Set();
for (const e of rows) {
  if (e.kind !== "ticket" || e.site !== "live") continue;
  const previous = live.get(e.number);
  if ((previous && (previous.reader !== e.reader || previous.amount !== e.amount))
      || !Number.isSafeInteger(e.amount) || e.amount < 0) conflicts.add(e.number);
  live.set(e.number,e);
}
const offers = rows.filter(e => e.kind === "offer");
if (offers.length > 1) throw Error("Multiple offers require cancellation history");
const receipts = [];
for (const offer of offers) {
  const included = new Set(offer.tickets);
  const volume = [...live.values()].reduce((s,e) => s+e.amount,0);
  const balanced = conflicts.size === 0 && included.size === offer.tickets.length
    && included.size === live.size && [...included].every(k => live.has(k))
    && volume === offer.amount && volume >= 20;
  const replies = rows.filter(e => e.kind === "market_receipt" && e.number === offer.number);
  receipts.push({slot:offer.slot,offer:offer.number,balanced,
    marketReference:balanced && replies.length === 1 ? replies[0].reference : null});
}
console.log(JSON.stringify({journalSha256,receipts,conflicts:[...conflicts]}));
