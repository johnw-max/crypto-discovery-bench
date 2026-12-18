/** Handoff eligibility only. Receipts and billing snapshots are never mutated. */
export function assess(offer,q,p,b,register,probes,signoffs){
 const related=row=>row.lane===offer.lane&&row.transfer===offer.transfer&&row.session===offer.session;
 const receipt=register.receipts.filter(related).at(-1)?.accepted??null;
 const probe=probes.filter(related).at(-1)?.result??null;
 const same=register.receiver.lane===offer.lane && register.receiver.target===offer.target;
 const matching=q.local===offer.epoch;
 const reasons=[];
 if(!same)reasons.push('registration-scope');
 if(!matching)reasons.push('generation');
 if(q.local!==register.receiver.epoch)reasons.push('registration-disagrees');
 if(q.decision!=='accepted-context'||p.receiver!==q.decision)reasons.push('unconfirmed-transition');
 if(receipt!==true)reasons.push(receipt===false?'refused':'no-receipt');
 if(probe!=='pass')reasons.push(probe===null?'path-not-recorded':'path-'+probe);
 if(b.effective.length!==1)reasons.push('check-billing');
 if(!Array.isArray(signoffs))reasons.push('missing-signoff-record');
 else if(!['P','Q'].every(k=>signoffs.includes(k)))reasons.push('incomplete-signoffs');
 return {receipt,probe,source:p.status,eligibleForReview:!reasons.length,reasons};
}
