import { createHash } from "node:crypto";

export function process(input, parents) {
  const verified = [], rejected = [];
  for (const row of input.document.items) {
    const data = [input.document.slot, row.domain, row.reader, row.ref, row.units].join("|");
    const fingerprint = createHash("sha256").update(data).digest("hex");
    if (fingerprint !== row.fingerprint || !Number.isSafeInteger(row.units) || row.units < 0) {
      rejected.push(row.ref);
      continue;
    }
    verified.push(row);
  }
  return { slot: input.document.slot, verified, rejected };
}
