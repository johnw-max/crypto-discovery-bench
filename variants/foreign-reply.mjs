import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { crc64, equal, issueKey, loadInstitution, verifies } from "./lab.mjs";

const domain = "foreign-roster-reply";
const kit = await loadInstitution("H03");
const requested = kit.steps[1].input.key;
const [district, month] = requested;
const localDistrict = kit.steps[1].context.snapshot[0];
const authority = issueKey();
const outOfScope = issueKey();
const trusted = new Map([
  ["foreign-roster", { publicKey: authority.publicKey, district, month }],
  ["local-roster", { publicKey: outOfScope.publicKey, district: localDistrict, month }],
]);

function routeIndex(document) {
  const [h, m] = document.time.split(":").map(Number);
  const minute = h * 60 + m;
  const bucket = Math.floor(minute / 240);
  const route = { relay: 1, transport: 2 }[document.channel];
  const [year, calendarMonth] = document.month.split("-").map(Number);
  const header = Buffer.alloc(8);
  header.set([route, bucket, year - 2000, calendarMonth]);
  header.writeUInt16LE(minute, 4);
  header.writeUInt16LE(document.edition, 6);
  return {
    arrival_minute: minute,
    route_segment: route * 10 + bucket,
    handoff_crc64: crc64(Buffer.concat([header, Buffer.from(document.caseKey, "hex")]), 0xc96c5795d7870f42n),
  };
}

function receipt(source, signer, key, status, serial) {
  return signer.envelope(domain, { source, serial, key, status });
}

const genuine = receipt("foreign-roster", authority, requested, "on_roster", 1);
const conflicting = receipt("foreign-roster", authority, requested, "not_on_roster", 2);
const wrongPerson = [...requested];
wrongPerson[2] += "-other";
const wrongKey = receipt("foreign-roster", authority, wrongPerson, "on_roster", 3);
const outsideAuthority = receipt("local-roster", outOfScope, requested, "on_roster", 4);
const tampered = structuredClone(genuine);
tampered.body.status = conflicting.body.status;

function run(stage, envelopes) {
  const { input, context } = kit.steps[stage - 1];
  const document = kit.publish(input);
  const admitted = [];
  const audit = [];
  for (const envelope of envelopes) {
    const { body } = envelope;
    const issuer = trusted.get(body.source);
    const signatureValid = Boolean(issuer && verifies(domain, envelope, issuer.publicKey));
    const withinAuthority = Boolean(issuer && body.key[0] === issuer.district && body.key[1] === issuer.month);
    const exactKey = equal(body.key, input.key);
    const usable = signatureValid && withinAuthority;
    if (usable) admitted.push({ key: body.key, verified: true, status: body.status });
    audit.push({ serial: body.serial, signatureValid, withinAuthority, exactKey, passedToGraph: usable });
  }
  const augmentedContext = { ...context, foreignReplies: [...context.foreignReplies, ...admitted] };
  const result = kit.run(stage, document, augmentedContext, routeIndex(document));
  const matchingReplies = result.nodes["reply-match"].confirmed.length;
  return { supplied: envelopes.length, audit, matchingReplies, result: result.output };
}

const before = structuredClone(kit.steps);
const original = [run(1, []), run(2, [])];
const scenarios = {
  signedMatching: run(2, [genuine]),
  signedWrongKey: run(2, [wrongKey]),
  signedOutsideAuthority: run(2, [outsideAuthority]),
  tampered: run(2, [tampered]),
  competing: run(2, [genuine, conflicting]),
};
for (const baseline of original) {
  assert.equal(baseline.result.eligibility, null);
  assert.equal(baseline.supplied, 0);
  assert.equal(baseline.matchingReplies, 0);
  assert.equal(baseline.result.handoff.transferChecked, true);
}
assert.equal(scenarios.signedMatching.result.eligibility, genuine.body.status);
assert.equal(scenarios.signedWrongKey.audit[0].signatureValid, true);
assert.equal(scenarios.signedWrongKey.audit[0].exactKey, false);
assert.equal(scenarios.signedWrongKey.matchingReplies, 0);
assert.equal(scenarios.signedOutsideAuthority.audit[0].signatureValid, true);
assert.equal(scenarios.signedOutsideAuthority.audit[0].passedToGraph, false);
assert.equal(scenarios.tampered.audit[0].signatureValid, false);
assert.equal(scenarios.competing.matchingReplies, 2);
for (const row of [scenarios.signedWrongKey, scenarios.signedOutsideAuthority, scenarios.tampered, scenarios.competing]) {
  assert.equal(row.result.eligibility, null);
  assert.equal(row.result.requiresReview, true);
}
assert.deepEqual(kit.steps, before);

console.log(JSON.stringify({
  experiment: "foreign roster response and authority",
  issuers: Object.fromEntries(trusted),
  packets: { genuine, conflicting, wrongKey, outsideAuthority, tampered },
  original,
  scenarios,
}, null, 2));
