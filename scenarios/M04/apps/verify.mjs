import {read,data,respond,hash} from './ink.mjs';
const {pins,probe,identity,snapshot,bid,reply,baseline}=data();
const ok=snapshot==='S40'?['A6','M2']:snapshot==='R42'?['A7','M2']:[];
if(!ok.includes(identity))throw Error('unavailable verification profile');
const doc=read(probe,identity,pins);
const offer=read(bid,'B8',pins);
const award=read(reply,'BAY',pins);
if(hash(bid)!==baseline[6]||hash(reply)!==baseline[7]||
 offer.id!==award.offer||award.receipt!==baseline[4]||doc.reader!==identity)throw Error('unbound evidence');
respond({id:identity,ref:doc.ref,document:hash(probe),reference:award.receipt});
