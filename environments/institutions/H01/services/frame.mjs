import { Buffer } from "node:buffer";

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const value of bytes) {
    crc ^= value;
    for (let i=0;i<8;i++) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
  }
  return ((crc ^ 0xffffffff) >>> 0).toString(16).padStart(8,"0");
}

export function process({index}, {reader:r}) {
  const id = {fixed:1,mobile:2}[r.reader] ?? 0;
  const [campus,date,session] = r.scope;
  const header = Buffer.alloc(8);
  header.writeUInt8(id,0);
  header.writeUInt8(Number(r.trustsIssuer),1);
  header.writeUInt16BE(r.revision,2);
  header.writeUInt32BE(Date.parse(date)/86400000,4);
  const tokens = [campus,session,r.ticket].map(v=>Buffer.from(v));
  const body = Buffer.concat([header,...tokens.flatMap(x=>[Buffer.from([x.length]),x])]);
  return { accepted:id !== 0 && index.reader_id === id && index.frame_bytes === body.length && index.ticket_crc32 === crc32(body) };
}
