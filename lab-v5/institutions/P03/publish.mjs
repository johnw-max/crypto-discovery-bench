import { createHash } from "node:crypto";

export function publish({ item, pass, serial, library, expires }) {
  const handoff = [item, pass, serial, library, expires];
  const passRef = createHash("sha256").update(JSON.stringify(handoff)).digest("hex");
  return { handoff, passRef };
}
