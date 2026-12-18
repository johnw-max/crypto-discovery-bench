import {verify} from 'node:crypto';
import {readFileSync as read} from 'node:fs';
import {requireValue,sha} from './link.mjs';
/** Reconciliation consumes already signed entries from the same operations window. */
const archiveKey=read('meter.pem'), sealKey=read('operations.pem');
export function entries(doc,packet){
 requireValue(packet && typeof packet.batch==='string','unavailable-source');
 const batch=JSON.parse(packet.batch);
 const bytes=Buffer.from(batch.payload,'base64');
 requireValue(verify(null,bytes,archiveKey,Buffer.from(batch.signature,'base64')),'archive-signature');
 const evt=JSON.parse(bytes);
 requireValue(evt.id==='charge-archive'&&evt.stage===doc.stage,'source-period');
 const operation=Buffer.from(packet.operation,'base64'),proof=Buffer.from(packet.receipt,'base64');
 requireValue(verify('sha256',operation,sealKey,proof),'office-signature');
 const op=JSON.parse(operation);
 requireValue(op.stage===doc.stage&&op.office==='n531'&&op.signed_mail===doc.wire&&op.document===doc.digest,'office-period');
 requireValue(op.parts['services.json']===sha(packet.services),'worklog');
 const log=JSON.parse(packet.services);
 const lines=log.workers.filter(x=>x.id===evt.id);
 requireValue(log.stage===doc.stage&&lines.length===1&&lines[0].stage===doc.stage&&
   lines[0].hash===sha(bytes)&&lines[0].transfer===sha(packet.batch)&&lines[0].input===evt.inputSHA256,'registered-batch');
 requireValue(Array.isArray(evt.result.charges),'charges');
 return {snapshot:evt.result.charges,receipt:sha(packet.batch)};
}
