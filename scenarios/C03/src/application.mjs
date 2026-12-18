import {business,need,writeOnce,ref} from './record.mjs';
import {readFileSync} from 'node:fs';
export function respond(input,ctx){
 const {row,installed,material,notice}=business(input,ctx);
 const scope=JSON.parse(readFileSync('scope.json'));
 need(installed.desk===scope.desktop&&row&&row.audience===scope.desktop,'no-local-request');
 need(material,'unavailable-public-material');
 need(row.issuedAt>=scope.from&&row.issuedAt<scope.until&&row.issuedAt<=input.at,'not-in-period');
 const item={source:notice.document,event:row,office:scope.desktop,material:material.leaf,cache:installed.local};
 const receipt=writeOnce('journal.json',item);
 return ctx.sign({round:input.round,receipt,item,catalog:ref(input.catalog),cache:ref(input.local)})
}
