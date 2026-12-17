import { createHash } from "node:crypto";

export function publish({ area, number, revision, action, registerSequence }) {
  const payload = [area, number, revision, action];
  const contentRef = createHash("sha256").update(JSON.stringify(payload)).digest("hex");
  return { payload, contentRef, registerSequence };
}
