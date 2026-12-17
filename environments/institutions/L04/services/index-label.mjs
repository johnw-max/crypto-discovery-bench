import {createHash} from "node:crypto";
import {Buffer} from "node:buffer";

function base32(bytes) {
  const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";let value=0,bits=0,out="";
  for(const byte of bytes){value=value*256+byte;bits+=8;while(bits>=5){bits-=5;out+=alphabet[(value>>bits)&31];}}
  if(bits)out+=alphabet[(value<<(5-bits))&31];
  return out;
}
export function process({index},{"west-folio":f}) {
  const ordered=[...f.rows].sort((a,b)=>a[2].localeCompare(b[2])||a[0].localeCompare(b[0])||a[3].localeCompare(b[3])||a[1].localeCompare(b[1])||a[4]-b[4]);
  const frame=[];let total=0,crc=0xffffffff;
  for(const [zone,serial,bill,unit,n] of ordered){
    for(const value of [bill,zone,unit,serial]){const b=Buffer.from(value);frame.push(b.length,...b);}
    let count=n;while(count>=128){frame.push(128+count%128);count=Math.floor(count/128);}frame.push(count);total+=n;
  }
  for(const byte of frame){crc^=byte;for(let i=0;i<8;i++)crc=(crc>>>1)^((crc&1)?0xeb31d82e:0);}
  const seal=Buffer.alloc(4);seal.writeUInt32BE((crc^0xffffffff)>>>0);
  return {label:base32(seal),valid:base32(seal)===index.label_checksum && index.piece_total===total &&
    index.bill_versions===new Set(ordered.map(row=>row[2])).size &&
    f.ref===createHash("sha256").update(JSON.stringify(f.rows)).digest("hex"), rows:ordered};
}
