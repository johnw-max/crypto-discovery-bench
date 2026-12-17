import {Buffer} from "node:buffer";
export function process({index},{bulletin:p}) {
  const presence=p.items===null?"missing":"provided";
  const header=Buffer.alloc(4); header.writeUInt32BE(p.batch);
  const area=Buffer.from(p.district), chunks=[header,Buffer.from([area.length]),area,Buffer.from([presence.length])];
  const rows=[...(p.items??[])].sort((a,b)=>a.number.localeCompare(b.number)||a.version-b.version||a.time.localeCompare(b.time));
  for(const row of rows) {
    const number=Buffer.from(row.number), [h,m]=row.time.split(":").map(Number), tail=Buffer.alloc(4);
    tail.writeUInt16BE(row.version,0);tail.writeUInt16BE(h*60+m,2);
    chunks.push(Buffer.from([number.length]),number,tail);
  }
  let crc=0xffffffff;
  for(const octet of Buffer.concat(chunks)) {
    crc^=octet;
    for(let i=0;i<8;i++) crc=(crc>>>1)^((crc&1)?0x82f63b78:0);
  }
  return {presence, consistent:index.list_presence===presence && index.row_count===rows.length && index.snapshot_crc32c===((crc^0xffffffff)>>>0).toString(16).padStart(8,"0")};
}
