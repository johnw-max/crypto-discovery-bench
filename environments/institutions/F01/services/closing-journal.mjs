import { createHash } from "node:crypto";

export function process(input, parents) {
  const {batch,notices,journalIndex}=input.document;
  const receipt = input.document.checkedReceipt;
  const checkedReceipt = receipt === null ? null : {
    verificationNumber: receipt.verificationNumber, label: receipt.label
  };
  const intact=createHash("sha256").update(JSON.stringify({batch,checkedReceipt,notices})).digest("hex")===journalIndex;
  return {batch,receipt:intact?checkedReceipt:null,notices:intact?notices:[],intact};
}
