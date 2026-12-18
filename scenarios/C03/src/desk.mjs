import {business,gate,ref,need} from './record.mjs';
import {readFileSync} from 'node:fs';
export function respond(input,ctx){
 const {notice,installed,gap,row,material}=business(input,ctx),round=input.round;
 const site=JSON.parse(readFileSync('scope.json'));
 need(installed.desk===site.desktop,'wrong-desktop');
 const status=(reason,confirmed=[])=>ctx.sign({round,at:input.at,reason,gap,confirmed,document:notice.document,catalog:ref(input.catalog),cache:ref(input.local),callback:input.callback?ref(input.callback):null});
 if(!row)return status('no-local-assertion');
 if(!material)return status('public-material-not-installed');
 if(!input.callback)return status('receipt-outstanding');
 const answer=gate(input.callback,'application',ctx,round);
 need(answer.cache===ref(input.local)&&answer.catalog===ref(input.catalog),'receipt-origin');
 const original={source:notice.document,event:row,office:site.desktop,material:material.leaf,cache:installed.local};
 need(ref(original)===answer.receipt&&answer.receipt===ref(answer.item),'wrong-receipt');
 need(row.issuedAt<=input.at&&row.issuedAt>=site.from&&row.issuedAt<site.until,'not-in-period');
 return status('receipt-matched',[{assertion:row.assertion,identity:row.identity}])
}
