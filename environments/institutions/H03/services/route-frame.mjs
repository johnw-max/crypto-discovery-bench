import {Buffer} from "node:buffer";

const poly=0xc96c5795d7870f42n, mask=(1n<<64n)-1n;
function crc64(bytes) {
  let crc=mask;
  for (const b of bytes) {
    crc ^= BigInt(b);
    for (let i=0;i<8;i++) crc=(crc>>1n)^((crc&1n)?poly:0n);
  }
  return (crc^mask).toString(16).padStart(16,"0");
}
export function process({index},{"case-relay":r}) {
  const [h,m]=r.time.split(":").map(Number), minute=h*60+m, bucket=Math.floor(minute/240), route={relay:1,transport:2}[r.channel];
  const [year,month]=r.key[1].split("-").map(Number), head=Buffer.alloc(8);
  head.set([route,bucket,year-2000,month]); head.writeUInt16LE(minute,4); head.writeUInt16LE(r.key[3],6);
  const frame=Buffer.concat([head,Buffer.from(r.reference,"hex")]);
  return {observed:r.channel, transferChecked:index.route_segment===route*10+bucket && index.arrival_minute===minute && index.handoff_crc64===crc64(frame)};
}
