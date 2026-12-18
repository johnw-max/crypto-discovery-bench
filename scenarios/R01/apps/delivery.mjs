import {incoming,check,done,hash} from './ink.mjs';
const {signed,keys,manifest,receipt,expected}=incoming();
const {contract,endorsements}=check(signed,'Violet',keys);
if(contract.format!=='Violet'||contract.book!=='live'||contract.batch!==expected.batch||contract.fp!==expected.fp||
 contract.anchor!==expected.anchor||contract.positive!==expected.total)throw Error('wrong filing');
const names=new Set();
for(const item of endorsements){
 const name=item.body.name;
 if(!['desk1','desk2'].includes(name)||check(item,name,keys).docket!==hash(contract))throw Error('different docket');
 names.add(name);
}
if(names.size<2)throw Error('duplicate reviewer');
const entries=contract.rows.map(x=>[x.merchant,x.send,x.carry]);
if(hash(entries)!==hash(manifest)||!entries.every(([id,s,c])=>!!id&&s>=0&&c<=0&&s*c===0))throw Error('account mismatch');
if(receipt && (receipt.batch!==contract.batch||receipt.channel!=='transport'||receipt.time<expected.time||receipt.matched_dispatch!==true))throw Error('unbound acknowledgement');
done({batch:contract.batch,document:hash(signed),transport:receipt?.time??null,bankAuthorization:null,settlement:null});
