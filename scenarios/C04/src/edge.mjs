import {verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {need,ref,digest,immutable} from './protocol.mjs';
export function handle({round},ctx){
 const prefix='r'+round+'/',raw=readFileSync(prefix+'document.json');
 need(verify(null,raw,readFileSync(prefix+'signer.pem'),readFileSync(prefix+'detached.sig')),'source-signature');
 const doc=JSON.parse(raw);need(doc.stage===round&&doc.name==='n975','unexpected-office');
 const seen=new Set();
 return doc.document.packages.map(record=>{
  const {region,connection,batch,format,transferId:id,connectionRecord:link}=record;
  need(link&&ref([region,connection,batch,format])===id&&!seen.has(id),'not-unique');seen.add(id);
  need(Number.isInteger(format)&&Number.isInteger(connection)&&/^\d+$/.test(batch)&&/^\d+$/.test(link.terminal)&&/^(?:Coast|Island)$/.test(region),'package-fields');
  // New non-personal record totals are deterministic fixture content, not data from a customer.
  const extra=format>=6;
  const columns=['version','region','connection','terminal','batch','measure','count',...(extra?['revision']:[])];
  const rows=['opened','resolved'].map((metric,i)=>[format,region,connection,link.terminal,batch,metric,1+parseInt(id.slice(i*2,i*2+2),16)%23,...(extra?['adjusted']:[])]);
  const report=Buffer.from([columns,...rows].map(r=>r.join(',')).join('\n')+'\n');
  immutable('prepared/'+id+'.origin',Buffer.from(JSON.stringify(record)));
  const repeated=immutable('prepared/'+id+'.csv',report);
  return ctx.sign({round,source:digest(raw),origin:ref(record),id,region,connection,batch,format,terminal:link.terminal,at:link.time,
   ingress:link.ingress,content:digest(report),repeated})
 })
}
