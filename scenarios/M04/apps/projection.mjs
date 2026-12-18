// Authorize a local annotation only, never alter the filed documents.
import {data,read,respond,hash} from './ink.mjs';
const {packet,pins,display,day,slot}=data();
if(!packet)respond({state:'defer',available:false});
else{
 const row=read(packet,'A7',pins);
 if(row.day!==day||row.slot!==slot||row.issued>display.at||row.group!=='PINE'||row.env!=='live')throw Error('wrong preview source');
 respond({state:'linked',available:true,ref:row.ref,units:row.units,time:display.at,estimate:display.units,source:hash(packet)});
}
