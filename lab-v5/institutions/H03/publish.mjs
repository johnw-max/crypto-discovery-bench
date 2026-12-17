import { createHash } from "node:crypto";

export function publish({ key, channel, time }) {
  const [district, month, applicant, edition] = key;
  const caseKey = createHash("sha256").update(JSON.stringify(key)).digest("hex");
  return { district, month, applicant, edition, channel, time, caseKey };
}
