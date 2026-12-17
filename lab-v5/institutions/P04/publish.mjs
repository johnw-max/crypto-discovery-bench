import { createHash } from "node:crypto";

function readOrdinal(value) {
  const text = String(value);
  if (!/^[0-9]+$/u.test(text) || !Number.isSafeInteger(Number(text))) {
    throw new TypeError("invalid ordinal");
  }
  return Number(text);
}

export function publish({ date, deliveries }) {
  return {
    rows: deliveries.map(([domain, window, tender, edition, serial, clock, receipt, content, validMark]) => {
      const fields = [window, tender, readOrdinal(edition), readOrdinal(serial), `${date} ${clock} UTC`];
      const textRef = createHash("sha256").update(JSON.stringify(fields)).digest("hex");
      return { fields, textRef, clock, domain, receipt, content, validMark };
    }),
  };
}
