import { createHash } from "node:crypto";

export function publish({ tenant, object, fromLabel, fromVersion, toLabel, toVersion, at }) {
  const previous = { tenant, object, label: fromLabel, version: fromVersion };
  const staged = { tenant, object, label: toLabel, version: toVersion };
  const changeRef = createHash("sha256").update(JSON.stringify([previous, staged, at])).digest("hex");
  return { previous, staged, changeRef, at };
}
