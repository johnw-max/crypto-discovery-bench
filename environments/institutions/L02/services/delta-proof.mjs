import {Buffer} from "node:buffer";
function varint(n) {const out=[];while(n>=128){out.push(128+n%128);n=Math.floor(n/128);}return [...out,n];}
export function process({index},{logger}) {
  const label=v=>{const b=Buffer.from(v);return [b.length,...b];};
  const rows=[...logger.rows].sort((a,b)=>a.sequence-b.sequence||a.temperature-b.temperature||a.signature.localeCompare(b.signature));
  const data=logger.lot.flatMap(label);
  let previous=null,distinct=0,repeats=0,gaps=0;
  for(const row of rows) {
    if(previous && previous.sequence===row.sequence && previous.temperature===row.temperature && previous.signature===row.signature){repeats++;continue;}
    const delta=row.sequence-(previous?.sequence??0);
    if(delta>0){distinct++;if(previous)gaps+=delta-1;}
    const zigzag=row.temperature>=0?2*row.temperature:-2*row.temperature-1;
    data.push(...varint(delta),...varint(zigzag),...label(row.signature));previous=row;
  }
  let crc=0xffffffff;
  for(const v of data){crc^=v;for(let i=0;i<8;i++)crc=(crc>>>1)^((crc&1)?0xedb88320:0);}
  return {distinct,repeats,gaps,matches:index.delta_crc32===((crc^0xffffffff)>>>0).toString(16).padStart(8,"0") &&
    index.distinct_sequences===distinct && index.repeated_measurements===repeats && index.interior_gaps===gaps};
}
