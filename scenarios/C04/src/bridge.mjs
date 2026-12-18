import {readFileSync} from 'node:fs';
import {record,source,need,ref,digest,encode,immutable,same} from './protocol.mjs';
export function handle({round,edge},ctx){
 const entry=record(edge,ctx,round);
 const {region,terminal,connection,batch,format,id}=entry;
 const book=source('shore-routes',round);
 const valid=book.result.routes.filter(x=>x[0]===region&&x[1]===terminal);
 need(region===book.result.region&&valid.length===1,'region-or-route');
 const [,,tenant,queue]=valid[0];
 const raw=readFileSync('r'+round+'/'+id+'.csv');
 need(digest(raw)===entry.content,'altered-report');
 const [columns,...rows]=raw.toString().trimEnd().split('\n').map(x=>x.split(','));
 need(rows.length>0&&rows.every(r=>same(r.slice(0,5),[String(format),region,String(connection),terminal,batch])),'report-header');
 const formatOK=format===book.result.format&&same(columns,['version','region','connection','terminal','batch','measure','count']);
 let material=entry.content;
 if(!formatOK){
  const bytes=encode({id,region,tenant,queue,connection,terminal,batch,received:format,required:book.result.format,reason:'unsupported-file-version',source:entry.content});
  immutable('notices/'+id+'.json',bytes);material=digest(bytes)
 }
 return ctx.sign({round,id,ledger:book.digest,envelope:ref(edge),queue,tenant,formatOK,material})
}
