import {verify,createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {need,ref,digest,journal,same,acceptable} from './protocol.mjs';
export function handle({round,report,day,op},ctx){
 if(op==='format'){
  const material=acceptable(report,ctx,day);
  need(material.subject===ref(material.opinion),'wrong-subject');
  return ctx.sign({round,original:ref(report),format:material.edition})
 }
 const folder='r'+round+'/',bytes=readFileSync(folder+'document.json');
 need(verify(null,bytes,readFileSync(folder+'signer.pem'),readFileSync(folder+'detached.sig')),'envelope-signature');
 const doc=JSON.parse(bytes);need(doc.stage===round&&doc.name==='n358','wrong-sender');
 const {attachment,dossier_index,recorded_signature_status:recorded}=doc.document;
 need(ref(attachment)===dossier_index,'attachment-digest');
 const column=attachment.case+','+attachment.object+','+attachment.report+','+recorded+'\n';
 const exported=createHash('sha224').update(column).digest('hex');
 need(same(report.body.opinion,attachment)&&report.body.day===day,'different-report');
 let verified=null;
 if(recorded==='valid'){
  const signed=acceptable(report,ctx,day);
  need(signed.subject===dossier_index,'wrong-subject');
  verified=ref(report)
 }
 return journal('inbox',ctx.sign({round,attachment,dossier_index,recorded,preserved:ref(report),verified,day,exported,origin:digest(bytes)}))
}
