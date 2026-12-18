import {allowed,entry,load,ownKey,qualify,readSigned,sha,signed,stageNumber} from './identity-wire.mjs';

const [action,dir,stageArg]=process.argv.slice(2);
entry(()=>{
  allowed(action==='receive','invalid_archive_action');
  const stage=stageNumber(stageArg);
  const delivery=load(dir,'delivery.json');
  const item=readSigned(delivery,load(dir,'n379.pub.pem'),'payout');
  allowed(item.issuer==='n379' && item.audience==='n381' && item.purpose==='f04-payout-to-archive' &&
    item.stage===stage && item.paymentObserved===false,'payout_scope');
  const expected=qualify(dir,stage);
  allowed(item.claimDigest===expected.covers.claimDigest && item.approvalDigest===expected.covers.approvalDigest,'payout_evidence_binding');
  if (expected.eligible) {
    allowed(item.status==='queued_for_release' && item.queued?.instructionId===expected.instructionId &&
      Object.entries(expected.covers).every(([key,val])=>item.queued[key]===val),'payout_release_data');
  } else {
    allowed(item.status==='no_instruction' && item.queued===null,'payout_queue_absence');
  }
  return signed({purpose:'f04-archive-receipt',issuer:'n381',audience:'n379',stage,
    status:expected.eligible?'archived_queued_instruction':'documented_no_instruction',
    queueState:item.status,deliverySha:sha(delivery),instructionId:item.queued?.instructionId??null,
    paymentObserved:false},ownKey(dir,'n381.pub.pem'));
});
