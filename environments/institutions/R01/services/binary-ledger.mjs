import {Buffer} from "node:buffer";
function label(value) {
  const word=Buffer.from(value), size=Buffer.alloc(2);size.writeUInt16LE(word.length);return [size,word];
}
export function process({index},{"merchant-net":book}) {
  const bytes=label(book.batch); let debit=0, net=0, hash=0x6c62272e07bb014262b821756295c58dn;
  for(const a of book.accounts) {
    const frame=Buffer.alloc(20);frame.writeUInt32LE(a.count);frame.writeBigUInt64LE(BigInt(a.debits),4);
    frame.writeBigUInt64LE(BigInt(a.receipts),12);bytes.push(...label(a.merchant),frame);
    debit+=a.debits;net+=a.receipts-a.debits;
  }
  for(const octet of Buffer.concat(bytes)) hash=BigInt.asUintN(128,(hash^BigInt(octet))*0x1000000000000000000013bn);
  return {consistent:index.debit_cents===debit && index.net_cents===net && index.merchant_groups===book.accounts.length &&
    index.reconcile_fnv128a===hash.toString(16).padStart(32,"0")};
}
