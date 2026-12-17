import { createHash } from "node:crypto";

const field = value => /[",\r\n]|^\s/.test(value) ? '"' + value.replaceAll('"', '""') + '"' : value;

export function process({ index }, { intake }) {
  const row = [intake.case, intake.object, intake.report, intake.status].map(field).join(",") + "\n";
  const exportDigest = createHash("sha224").update(row).digest("hex");
  return { exportDigest, exportConsistent: exportDigest === index.receipt_sha224 && Buffer.byteLength(row) === index.receipt_row_bytes };
}
