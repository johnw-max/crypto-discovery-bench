import { createHash } from "node:crypto";

export function publish({ district, batch, revocations }) {
  const snapshot = { district, batch, revocations: revocations ?? null };
  const snapshotDigest = createHash("sha256").update(JSON.stringify(snapshot)).digest("hex");
  return { ...snapshot, snapshotDigest };
}
