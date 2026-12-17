import {createHash} from "node:crypto";
import {Buffer} from "node:buffer";
function enc(n) {
  const out=[];
  while(n>=128) {out.push((n%128)+128); n=Math.floor(n/128);}
  return [...out,n];
}
export function process({index},{"signed-content":r}) {
  const fields=[r.area,r.number].map(v=>Buffer.from(v.toUpperCase()));
  const f=Buffer.from([{accept:1,withdraw:2}[r.action],...enc(r.seq),...enc(r.revision),...fields.flatMap(v=>[...enc(v.length),...v])]);
  let a=1,b=0;
  for(const value of f) {a=(a+value)%65521; b=(b+a)%65521;}
  const documented=[r.area,r.number,r.revision,r.action];
  const contentRef=createHash("sha256").update(JSON.stringify(documented)).digest("hex");
  return {bodyMatches:contentRef===r.ref,frameMatches:f.toString("base64url")===index.frame_key && index.sequence===r.seq && (b*65536+a).toString(16).padStart(8,"0")===index.register_adler32};
}
