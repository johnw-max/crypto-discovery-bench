import {data,read,respond,hash} from './ink.mjs';
const {pins,day,contract,slot,intake,minimum,asOf,bid,replies,registered}=data();
const outcome={status:'no-submission',ledgerAvailable:replies!==null};
if(bid){
 const offer=read(bid,'B8',pins);
 const refs=intake.unique.map(x=>x.ref);
 const basis=intake.unique.map(x=>x.seal);
 const good=intake.eligible && offer.day===day && offer.contract===contract && offer.slot===slot &&
   intake.observed.every(r=>r.at<=offer.at) && offer.at<=asOf && offer.at<=slot && offer.units===intake.net && offer.units>=minimum &&
   hash(offer.refs)===hash(refs) && hash(offer.basis)===hash(basis);
 const matches=(replies??[]).map(x=>read(x,'BAY',pins)).filter(x=>x.day===day && x.contract===offer.contract &&
   x.slot===offer.slot && x.offer===offer.id && x.units===offer.units && x.receipt &&
   x.at>=offer.at && x.at<=asOf && x.env==='live');
 outcome.status=!good?'reconcile':matches.length!==1||matches[0].receipt!==registered?'unconfirmed':matches[0].decision!=='awarded'?'not-awarded':'confirmed';
 if(outcome.status==='confirmed')outcome.award={day,slot,contract,offer:offer.id,receipt:matches[0].receipt,units:offer.units,
   bid:hash(bid),returnHash:hash(replies.find(x=>hash(x.body.record)===hash(matches[0])))};
}
respond(outcome);
