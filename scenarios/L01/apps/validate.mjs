import {input,hash,emit,read,formal,tuple} from './marks.mjs';
import {ok} from 'node:assert/strict';
const {documents,packets,until}=input();
const docs=documents.map(x=>read(x,'issuer'));
for(const {doc} of docs)ok(hash(tuple(doc))===doc.index,'bad index');
const logged=packets.map(({counter,receipt})=>{
 const actor=counter==='practice'?counter:formal(counter);
 const ticket=read(read(receipt,'clerk'),actor);
 const [at,carrier,bill,edition,manifest,action,lane]=ticket.event;
 ok(counter===(lane==='lab'?'practice':carrier)&&(until==='02:10'?at<until:at<=until),'misrouted or future');
 const issued=docs.find(x=>x.doc.index===ticket.ref);
 ok(issued&&issued.issued<=at&&ticket.ref===hash([carrier,bill,edition,manifest]),'different issue');
 return {at,carrier,bill,edition,manifest,action,lane,address:hash(receipt)};
});
emit({docs,logged,until});
