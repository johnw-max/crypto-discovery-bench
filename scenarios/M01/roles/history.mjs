import {verify,constants} from 'node:crypto';
import {worker,check,sha} from './proof.mjs';
worker(({archive,reader,key},ctx,id)=>{
 check(id==='n617','archive');
 const bytes=Buffer.from(archive.envelope,'base64');
 const result={version:bytes[0],reader,digest:sha(bytes)};
 if(bytes[0]!==reader)return {...result,opened:false,verified:null};
 const record=bytes.subarray(1);
 const verified=verify('sha256',record,{key,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:32},Buffer.from(archive.sig,'base64'));
 return {...result,opened:true,verified,lot:verified?JSON.parse(record).lot:null};
});
