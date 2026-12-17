import { createHash } from "node:crypto";

export function process(input, parents) {
  const {changeRef,at}=input.document;
  const pointer = ({tenant, object, label, version}) => ({tenant, object, label, version});
  const previous = pointer(input.document.previous);
  const staged = pointer(input.document.staged);
  const intact=createHash("sha256").update(JSON.stringify([previous,staged,at])).digest("hex")===changeRef;
  const [hour, minute] = at.split(":").map(Number);
  const indexAgrees = Number(staged.version) - Number(previous.version) === input.index.versionDelta &&
    (staged.label !== previous.label) === input.index.changedLabel &&
    hour * 60 + minute === input.index.changeMinute;
  return { previous, staged, at, intact, indexAgrees };
}
