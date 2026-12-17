import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { crc64, digest, equal, issueKey, loadInstitution, verifies } from "./lab.mjs";

const domain = "offline-counter-journal";
const kit = await loadInstitution("R02");
const [{ input, context }] = kit.steps;
const hill = { store: input.store, ...input.vouchers[0] };
const harbour = context.other_intake[0];

function localJournal(store, requests) {
  const bySerial = new Map();
  return requests.map((request, index) => {
    const prior = bySerial.get(request.serial);
    let action = "accepted";
    if (!prior) bySerial.set(request.serial, request);
    else action = prior.sale === request.sale && prior.cents === request.cents ? "idempotent" : "local_duplicate";
    return { store, sequence: index + 1, tick: index + 1, ...request, action };
  });
}

function createCounter({ store, serial, sale, cents }) {
  const signer = issueKey();
  const original = { serial, sale, cents };
  const requests = [original, { ...original }, { ...original, sale: sale + "-other" }];
  const body = { store, events: localJournal(store, requests) };
  return { publicKey: signer.publicKey, journal: signer.envelope(domain, body) };
}

function checkedRows(journal, store) {
  const publicKey = counterKeys.get(store);
  if (!publicKey || !verifies(domain, journal, publicKey)) throw new Error("Counter signature failed");
  const { body } = journal;
  if (body.store !== store) throw new Error("Counter scope mismatch");
  const requests = body.events.map(({ serial, sale, cents }) => ({ serial, sale, cents }));
  if (!equal(body.events, localJournal(store, requests))) throw new Error("Counter sequence or replay classification failed");
  return body.events.filter(row => row.action === "accepted").map(({ store: location, serial, sale, cents }) => ({
    store: location, serial, sale, cents,
  }));
}

function storeIndex(rows) {
  const ordered = [...rows].sort((a, b) => a.store.localeCompare(b.store) || a.serial.localeCompare(b.serial));
  const frame = [];
  let sum = 0;
  for (const row of ordered) {
    for (const field of [row.store, row.serial, row.sale]) {
      const bytes = Buffer.from(field);
      frame.push(bytes.length, ...bytes);
    }
    let amount = row.cents;
    while (amount >= 128) {
      frame.push(128 + amount % 128);
      amount = Math.floor(amount / 128);
    }
    frame.push(amount);
    sum += row.cents;
  }
  return {
    store_index_crc64: crc64(frame, 0xd800000000000000n),
    unique_vouchers: ordered.length,
    voucher_total: sum,
  };
}

const counters = [createCounter(hill), createCounter(harbour)];
const stores = [hill.store, harbour.store];
const counterKeys = new Map(counters.map((bundle, i) => [stores[i], bundle.publicKey]));
const journalsBefore = counters.map(bundle => digest(bundle.journal));
const arrivals = [context.received_at, harbour.arrived].sort();

function reconcile(order) {
  const [fromHill, fromHarbour] = counters.map((bundle, i) => checkedRows(bundle.journal, stores[i]));
  const arrivalsByStore = Object.fromEntries(order.map((store, i) => [store, arrivals[i]]));
  // This is the published exporter and the published center service graph.
  const document = kit.publish({ store: hill.store, vouchers: fromHill });
  const arrivalContext = {
    book: structuredClone(context.book),
    received_at: arrivalsByStore[hill.store],
    other_intake: fromHarbour.map(row => ({ ...row, arrived: arrivalsByStore[harbour.store] })),
  };
  return { order, ...kit.run(1, document, arrivalContext, storeIndex(document.rows)).output };
}

const hillFirst = reconcile(stores);
const harbourFirst = reconcile([...stores].reverse());
const tampered = structuredClone(counters[0]);
tampered.journal.body.events[0].cents += 1;
assert.throws(() => checkedRows(tampered.journal, hill.store), /Counter signature failed/);
assert.throws(() => checkedRows(counters[0].journal, harbour.store), /Counter signature failed/);
const resealed = issueKey().envelope(domain, tampered.journal.body);
assert.throws(() => checkedRows(resealed, hill.store), /Counter signature failed/);
for (const bundle of counters) {
  assert.deepEqual(bundle.journal.body.events.map(event => event.action), ["accepted", "idempotent", "local_duplicate"]);
}
assert.equal(hillFirst.loadAccepted, true);
assert.equal(harbourFirst.loadAccepted, true);
assert.equal(hillFirst.retained[hill.serial], hill.sale);
assert.equal(harbourFirst.retained[harbour.serial], harbour.sale);
assert.equal(hillFirst.heldDifferences[0].store, harbour.store);
assert.equal(harbourFirst.heldDifferences[0].store, hill.store);
assert.equal(hillFirst.currentPosting, harbourFirst.currentPosting);
assert.deepEqual(counters.map(bundle => digest(bundle.journal)), journalsBefore);

console.log(JSON.stringify({
  experiment: "offline voucher journals and arrival order",
  verifiedJournals: counters,
  journalDigestsBeforeAndAfter: counters.map((bundle, i) => [journalsBefore[i], digest(bundle.journal)]),
  reconciliations: [hillFirst, harbourFirst],
  controls: { tamperingRejected: true, wrongCounterRejected: true, replacementKeyRejected: true },
}, null, 2));
