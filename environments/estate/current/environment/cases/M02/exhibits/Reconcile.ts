// Isolated billing review. Original signed records remain immutable.
type Reading={device:string,period:string,originalSeq:number,cohort:string,batch:string,value:number};
type Item={body:Reading,public:string,verified:boolean,preEnrolled:boolean};
type Policy={original:string,named:Record<string,string>};
export function groupReads(rows:Item[], groups:Record<string,Policy>, period:string, prior:Set<string>) {
 const seen=new Set(prior), late:Reading[]=[], fresh:Reading[]=[], held:Item[]=[], repeated:Reading[]=[];
 for (const r of rows) {
  const x=r.body, p=groups[x.cohort], named=p?.named[x.batch];
  if (!p || !r.verified || (named && !r.preEnrolled) || r.public!==(named || p.original)) { held.push(r); continue; }
  const id=JSON.stringify([x.device,x.period,x.originalSeq]);
  if (seen.has(id)) { repeated.push(x); continue; }
  seen.add(id);
  if (x.period!==period) late.push(x); else fresh.push(x);
 }
 return {fresh,late,repeated,held};
}
export function readyForAdjustment(elapsed:number,duplicate:number,missing:number,signedBy:string,limit:number) {
 return elapsed>=0 && elapsed<=limit && !duplicate && !missing && signedBy==="Revenue";
}
