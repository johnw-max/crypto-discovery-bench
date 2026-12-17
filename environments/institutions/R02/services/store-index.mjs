import {createHash} from "node:crypto";
import {Buffer} from "node:buffer";
export function process({index},{"shop-export":p}) {
  const byKey=new Map(),mask=(1n<<64n)-1n;
  let conflict=false,cents=0,crc=mask;
  for(const r of p.rows) {
    const k=JSON.stringify([r.store,r.serial]), old=byKey.get(k);
    if(old && (old.sale!==r.sale || old.cents!==r.cents)) conflict=true;
    byKey.set(k,r);
  }
  for(const [,r] of [...byKey].sort(([a],[b])=>a.localeCompare(b))) {
    const bytes=[r.store,r.serial,r.sale].flatMap(s=>{const b=Buffer.from(s);return [b.length,...b];});
    let n=r.cents;while(n>=128){bytes.push(n%128+128);n=Math.floor(n/128);}bytes.push(n);
    for(const byte of bytes) {
      crc^=BigInt(byte);
      for(let i=0;i<8;i++) crc=(crc>>1n)^((crc&1n)?0xd800000000000000n:0n);
    }
    cents+=r.cents;
  }
  return {rows:[...byKey.values()],accepted:!conflict && byKey.size===index.unique_vouchers && cents===index.voucher_total &&
    (crc^mask).toString(16).padStart(16,"0")===index.store_index_crc64 &&
    createHash("sha256").update(JSON.stringify(p.rows)).digest("hex")===p.ref};
}
