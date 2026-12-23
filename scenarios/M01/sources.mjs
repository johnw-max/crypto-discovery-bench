import {verify,createHash,X509Certificate} from 'node:crypto';
import {readFileSync as read,existsSync as exists} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {join} from 'node:path';
import {sha,hash,check} from './roles/proof.mjs';
export const json=p=>JSON.parse(read(p));
export const digest=p=>sha(read(p));
export const material=join(import.meta.dirname,'material');
export function load(root){
 const lock=json(join(import.meta.dirname,'basis.json'));
 for(const [name,d] of Object.entries(lock)) check(digest(join(root,name))===d,'basis '+name);
 const unit=join(root,'institutions/M01'),site=join(root,'estate/current/environment/cases/M01');
 const graph=json(join(unit,'services/graph.json')).nodes,flow=json(join(unit,'flow.json'));
 const lines=json(join(site,'business/inputs.json')).lines;
 const notes=[1,2,3].flatMap(n=>json(join(site,'notes-'+n+'.json')));
 const layout=json(join(site,'layout.json'));
 const policy=json(join(material,'permits.json'));
 for(const [line,stored,active,,,required] of lines){
   const p=policy[line];check(p.active===active&&p.stored===stored&&same(p.required,required),'line exception');
 }
 check(notes.length===10 && graph.length===8 && flow.steps.length===2,'site');
 return {graph,flow,lines,notes,layout,policy,lock};
}
export function readRound(basis,stage,base){
 const step=basis.flow.steps[stage-1],at=step.at;
 const dir=join(base,'round-'+stage),files={};
 const bytes=p=>{const raw=read(join(dir,p));files[p]=sha(raw);return raw};
 const get=p=>JSON.parse(bytes(p)),document=bytes('exchange/document.json');
 const signed=JSON.parse(document),sender=bytes('exchange/sender.pem');
 check(verify(null,document,sender,bytes('exchange/detached.sig')) && sha(sender)===digest(join(base,'repos/n201/signer.pem')),'publisher');
 check(signed.name==='n201'&&signed.stage===stage,'delivery scope');
 const packet=signed.document,report=JSON.parse(packet.recordText);
 check(createHash('sha512').update(packet.recordText).digest('hex')===packet.recordChecksum && same(report,step.input.report),'report bytes');
 const delivery=get('exchange/trace.json'),answer=get('exchange/result.json'),scope=get('scope.json');
 const operation=bytes('technical/operation.json'),op=JSON.parse(operation);
 check(verify('sha256',operation,bytes('technical/receipt.pem'),bytes('technical/operation.sig')),'operation signature');
 const mail=bytes('exchange/outbox.json'),cred=get('technical/trace.json').credentials.dispatch;
 const leaf=new X509Certificate(bytes('nodes/n201/dispatch-store/service.crt'));
 check(sha(leaf.raw)===cred.cert && sha(leaf.publicKey.export({format:'der',type:'spki'}))===cred.spki,'dispatch certificate');
 check(op.stage===stage && op.office==='n850' && op.document===sha(document) && op.signed_mail===sha(mail) &&
    mail.equals(bytes('exchange/inbox.json'))&&delivery.received.delivery.sha256===sha(mail) &&
    delivery.received.delivery.der===cred.cert && delivery.received.delivery.status===200 &&
    delivery.received.signature_verified && delivery.stage===stage && delivery.at===at && delivery.transport==='tls','TLS transfer');
 const identity=json(join(base,'role-identities.json')),services=get('technical/services.json');
 check(services.registration===digest(join(base,'role-identities.json')) && scope.phase===stage,'registry');
 for(const name of ['trace.json','services.json'])check(op.parts[name]===files['technical/'+name],'operation coverage');
 const results={},inputs={},parents={};
 for(const [k,node] of basis.graph.entries()){
   const id=node.id,f='transactions/'+id;
   const key=bytes('nodes/svc-'+id+'/unit/signer.pem'),record=get(f+'.json');
   const payload=Buffer.from(record.payload,'base64'),v=JSON.parse(payload),worker=services.workers[k];
   check(sha(key)===identity.signers[id] && verify(null,payload,key,Buffer.from(record.signature,'base64')),'task signer '+id);
   const source=bytes(f+'.input.json');
   check(v.id===id && v.stage===stage && v.inputSHA256===sha(source) && worker.hash===sha(payload) &&
     worker.transfer===files[f+'.json'] && worker.pid===scope.hosts['svc-'+id].pid &&
     same(v.parents,Object.fromEntries(node.parents.map(x=>[x,parents[x]]))),'task path '+id);
   parents[id]=sha(payload);results[id]=v.result;inputs[id]=JSON.parse(source);
 }
 check(same(packet,inputs['gauge-frame'].document)&&same(step.context,inputs['qa-book'].context)&&
    same(step.context,inputs['line-plan'].context),'signed inputs');
 const ticket=results['quality-ticket'],register=results['article-review'].signed;
 check(answer.article===ticket.article && answer.lot===ticket.lot && answer.reconnected===ticket.reconnected &&
   (answer.qualityState==='quality-record-complete'?'quality-complete':answer.qualityState)===ticket.state &&
   same(register,step.context.qualityRegister[report.inspection]??[]),'receiver vs ticket');
 const targets=scope.targets.filter(x=>['n570','n746','n201','svc-tool-identity'].includes(x.node));
 const {selected,retained}=get('volumes.json');
 const materials={};
 for(const item of basis.layout.rounds[stage-1].files){
   const {node:name,volume,slot}=item;
   check(selected[name]?.includes(volume),'unobserved mount '+name);
   const relative=slot+'/'+item.items[0].file+'.crt';
   const raw=bytes('nodes/'+name+'/'+volume+'/'+relative);
   check(sha(raw)===retained[name][volume][relative],'scope mismatch');
   const cert=new X509Certificate(raw);
   materials[name]={volume,relative,cert:sha(cert.raw),spki:sha(cert.publicKey.export({format:'der',type:'spki'}))};
 }
 const jobs=get('technical/trace.json').result.invocations;
 const index=bytes('technical/index.json');
 check(jobs.length===2 && jobs[0].name===(process.platform==='linux'?'gauge.elf':'gauge.exe') && jobs[1].name===(process.platform==='linux'?'journal.elf':'journal.exe') &&
    jobs[0].input_sha256===sha(document) && jobs[0].output_sha256===sha(index) && jobs[1].input_sha256===sha(index),'compiled evidence');
 for(const job of jobs)check(job.exit===0 && job.parent===scope.hosts.n850.pid &&
    job.image===sha(bytes('software/n850/bin/'+job.name)),'deployed image');
 let second=null;
 if(stage===2){
   const raw=read(join(base,'operations/activity/events.json'));
   check(sha(raw)===json(join(base,'operations/startup.json')).activity['events.json'],'business source drift');
   const events=JSON.parse(raw),[line,stored,active,reconnectAt,inspection,required,signers,lot]=basis.lines[1];
   const link=events.find(x=>x.kind==='reconnect'&&x.tool===line);
   const qa=events.find(x=>x.kind==='inspection'&&x.tool===line);
   check(link.stored===stored && link.active===active && link.time===reconnectAt && qa.piece===inspection &&
      same(qa.entries,Object.fromEntries(required.map(r=>[r,signers.includes(r)]))),'line two handoff');
   second={file:sha(raw),link,qa};
 }
 const live=services.workers[basis.graph.findIndex(x=>x.id==='tool-identity')].readback;
 return {mode:'native start',at,report,ticket,register,anchor:sha(operation),files,targets,selected,cred,live,materials,jobs,second,
    diskLeaf:exists(join(dir,'nodes/svc-tool-identity/unit/service.crt'))};
}
