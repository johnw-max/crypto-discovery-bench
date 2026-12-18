import {incoming,stamp,check,done} from './ink.mjs';
const {record,keys,secret}=incoming();
if(record.book!=='lab'||record.format!=='Juniper')throw Error('format desk only');
const envelope=stamp('Juniper',secret,record);
const parsed=check(JSON.parse(JSON.stringify(envelope)),'Juniper',keys);
done({batch:parsed.batch,envelope,formatOnly:true});
