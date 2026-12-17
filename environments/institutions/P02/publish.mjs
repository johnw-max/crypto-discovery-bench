import { createHash } from "node:crypto";

export function publish({ decisions }) {
  const envelopes = decisions.map((raw) => {
    const ref = createHash("sha256").update(JSON.stringify(raw)).digest("hex");
    return { ref, raw };
  });
  return { envelopes };
}
