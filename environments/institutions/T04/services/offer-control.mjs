import { createHash } from "node:crypto";
import { Buffer } from "node:buffer";

export function process(input, parents) {
  const {source_retained,context_reference}=input.document;
  const {lane,transfer,session,epoch,target}=input.document.offer;
  const offer = {lane,transfer,session,epoch,target};
  const intact = createHash("sha256").update(JSON.stringify(offer)).digest("hex") === context_reference;
  const indexToken = Buffer.from(input.index.controlToken, "base64url");
  const indexAgrees = createHash("sha512-256").update(indexToken).digest("hex") === input.index.tokenSHA512_256 &&
    input.index.epoch === epoch && input.index.retainedFlag === Number(source_retained);
  return {offer,retained:source_retained,intact,indexAgrees};
}
