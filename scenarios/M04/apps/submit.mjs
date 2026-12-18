// Produce a signed document only. No network or downstream delivery.
import {data,issue,respond} from './ink.mjs';
const {request,intake,day,asOf,slot,contract,privateKey}=data();
if(!intake.eligible || request.slot!==slot || request.units!==intake.net ||
   contract!==request.contract || request.at>asOf || request.at>slot)throw Error('not ready');
const doc={day,slot,contract,id:request.id,units:request.units,at:request.at,
  refs:intake.unique.map(x=>x.ref),basis:intake.unique.map(x=>x.seal)};
respond(issue('B8',privateKey,doc));
