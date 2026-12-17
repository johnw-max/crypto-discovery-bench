import { createHash } from "node:crypto";

export function publish({ volume, copy, revision, members }) {
  const manifest = [volume, copy, revision, members];
  const manifestRef = createHash("sha256").update(JSON.stringify(manifest)).digest("hex");
  return { manifest, manifestRef };
}
