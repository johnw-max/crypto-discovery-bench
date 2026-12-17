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

// The managed fleet reconciles activated builds against its last inventory.
const snapshots = rows.filter(e => e.kind === "inventory");
if (snapshots.length !== 1) throw Error("One fleet snapshot required");
const [snapshot] = snapshots;
const live = [], discrepancies = [];
for (const activation of rows.filter(e => e.kind === "activate")) {
  const arrivals = rows.filter(e => e.kind === "deliver" && e.channel === "managed"
    && e.artifact === activation.artifact && e.chain === activation.chain
    && e.timestamp_proof === activation.timestamp_proof && e.at <= activation.at);
  const installed = snapshot.installed[activation.channel];
  const matched = arrivals.length === 1 && activation.at <= snapshot.at
    && installed === activation.artifact && Boolean(activation.timestamp_proof);
  (matched ? live : discrepancies).push({channel:activation.channel, artifact:activation.artifact});
}
const held = rows.filter(e => e.kind === "hold").map(e => e.channel);
console.log(JSON.stringify({journalSha256, inventoryAt:snapshot.at, live, discrepancies, held}));
