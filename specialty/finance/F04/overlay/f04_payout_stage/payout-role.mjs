import {allowed,entry,load,ownKey,qualify,readSigned,sha,signed,stageNumber} from './identity-wire.mjs';

const [action,dir,stageArg]=process.argv.slice(2);
entry(()=>{
  const stage=stageNumber(stageArg);
  if (action==='emit') {
    const claim=qualify(dir,stage);
    const queue=JSON.parse(load(dir,'queue-view.json'));
    allowed(queue.present===claim.eligible,'queue_count');
    if (claim.eligible) {
      allowed(queue.state==='queued_for_release' && queue.instructionId===claim.instructionId &&
        Object.entries(claim.covers).every(([key,val])=>queue[key]===val),'queue_values');
    } else {
      allowed(Object.keys(queue).length===1,'unexpected_queue_payload');
    }
    return signed({purpose:'f04-payout-to-archive',issuer:'n379',audience:'n381', stage,
      status:claim.eligible?'queued_for_release':'no_instruction',
      claimDigest:claim.covers.claimDigest,approvalDigest:claim.covers.approvalDigest,
      queued:claim.eligible?{instructionId:claim.instructionId,...claim.covers}:null,
      paymentObserved:false},ownKey(dir,'n379.pub.pem'));
  }
  allowed(action==='read-ack','invalid_payout_action');
  const delivery=load(dir,'delivery.json');
  const receipt=readSigned(load(dir,'receipt.json'),load(dir,'n381.pub.pem'),'archive');
  const delivered=readSigned(delivery,load(dir,'n379.pub.pem'),'payout');
  allowed(receipt.purpose==='f04-archive-receipt' && receipt.issuer==='n381' && receipt.audience==='n379' &&
    receipt.stage===stage && receipt.deliverySha===sha(delivery) &&
    receipt.queueState===delivered.status && receipt.paymentObserved===false &&
    receipt.instructionId===(delivered.queued?.instructionId??null),'archive_scope');
  return Buffer.from(JSON.stringify(receipt)+'\n');
});
