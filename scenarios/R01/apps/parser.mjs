import {incoming,check,done} from './ink.mjs';
const {bytes,keys}=incoming();
let parsed=false;
try{
 const input=JSON.parse(bytes);
 const record=check(input,'Juniper',keys);
 parsed=record.book==='lab'&&record.format==='Juniper';
}catch{parsed=false}
done({parsed,decision:parsed?'keep-rehearsal-only':'withdraw-preview-and-restore-directory',productionChange:false,bankLimitTested:false});
