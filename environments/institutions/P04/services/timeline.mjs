import {Buffer} from "node:buffer";
export function process({index},p) {
  const rows=p["delivery-book"].rows, stamps=new Map();
  let conflict=false;
  for(const row of rows) {
    const f=row.fields, key=[JSON.stringify(f[0]),JSON.stringify(f[1]),f[2],...([row.domain,row.receipt,row.content,row.textRef].map(x=>JSON.stringify(x)))].join("/");
    const [h,m,s]=row.clock.split(":").map(Number), seconds=h*3600+m*60+s;
    const signature=JSON.stringify([f,seconds,row.validMark]);
    if(stamps.has(key) && stamps.get(key).signature!==signature) conflict=true;
    stamps.set(key,{key,row,seconds,signature});
  }
  const timeline=[...stamps.values()].sort((a,b)=>a.seconds-b.seconds || (a.key<b.key?-1:a.key>b.key?1:0));
  let crc=0xffffffff;
  for(const t of timeline) {
    const header=Buffer.alloc(9); header.writeUInt32BE(t.seconds,0);header.writeUInt32BE(t.row.fields[3],4);header[8]=Number(t.row.validMark);
    for(const byte of Buffer.concat([header,Buffer.from(t.key),Buffer.of(0)])) {
      crc^=byte;
      for(let i=0;i<8;i++) crc=(crc>>>1)^((crc&1)?0xedb88320:0);
    }
  }
  return {rows:timeline.map(t=>t.row), reliable:!conflict && timeline.length===index.unique_receipts &&
    rows.length-timeline.length===index.replays && ((crc^0xffffffff)>>>0).toString(16).padStart(8,"0")===index.timeline_crc32};
}
