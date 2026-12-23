// Single-use, offline closing controller. Never creates a journal or sends a report.
import {strict as assert} from "node:assert";
import {createHash, createPublicKey, generateKeyPairSync, sign, verify} from "node:crypto";
import {readFileSync} from "node:fs";
import {createInterface} from "node:readline";
import {pathToFileURL} from "node:url";

const hash=b=>createHash("sha256").update(b).digest("hex");
const unpack=s=>Buffer.from(s,"base64");

function decision(blob,publicKey,pin,stage,batch) {
  const env=JSON.parse(blob.toString("utf8"));
  const payload=unpack(env.payload);
  const registered=hash(publicKey)===pin;
  const signer=createPublicKey(publicKey);
  const valid=registered && signer.asymmetricKeyType==="ed25519" && verify(null,payload,signer,unpack(env.signature));
  const body=JSON.parse(payload.toString("utf8"));
  const scoped=body.id==="closing-journal" && body.stage===stage && body.result.batch===batch;
  const state=!registered?"unregistered-journal-key":!valid?"wrong-signature":!scoped?"wrong-batch-or-round":
     body.result.closingApproved===true?"eligible":"withheld-by-closing";
  return {stage,batch,closing_package_sha256:hash(blob),source_payload_sha256:hash(payload),
          state,approved:state==="eligible"};
}
export function evaluate(input,stage) {
  const {batch,pin,other,nonce}=input;
  assert.ok([1,2].includes(stage));
  assert.equal(input.stage,stage);
  assert.equal(input.role,"n129");
  assert.equal(input.scope,"F01/day-end");
  assert.match(nonce,/^[0-9a-f]{64}$/);
  assert.notEqual(pin,other);
  const journal=unpack(input.arrival), key=unpack(input.publicKey), changed=unpack(input.modified);
  const bound=(data,round,b,which=pin)=>decision(data,key,which,round,b);
  return {scope:input.scope,stage,batch,nonce,pin,other,live:bound(journal,stage,batch),controls:{
      modified:bound(changed,stage,batch),
      wrong_round:bound(journal,3-stage,batch),
      wrong_batch:bound(journal,stage,batch+"-other"),
      wrong_registration:bound(journal,stage,batch,other)}};
}
async function adjudicate() {
  assert.equal(process.platform,"linux");
  assert.equal(process.getuid(),65129);
  const stage=Number(process.argv[2]);
  const {privateKey,publicKey}=generateKeyPairSync("ed25519");
  const descriptor=publicKey.export({format:"pem",type:"spki"});
  const program=hash(readFileSync(new URL(import.meta.url)));
  const lines=createInterface({input:process.stdin,terminal:false});
  const emit=x=>process.stdout.write(JSON.stringify(x)+"\n");
  emit({role:"n129",uid:process.getuid(),stage,node:process.version,pid:process.pid,program,signer:descriptor});
  let issued=false;
  for await(const line of lines){
    assert.ok(line.length>0 && line.length<65536);
    const body=Buffer.from(JSON.stringify(evaluate(JSON.parse(line),stage)));
    const signature=sign(null,body,privateKey);
    assert.ok(verify(null,body,publicKey,signature));
    emit({payload:body.toString("base64"),signature:signature.toString("base64")});
    issued=true;
    break;
  }
  lines.close();
  assert.ok(issued);
}
if(process.argv[1] && pathToFileURL(process.argv[1]).href===import.meta.url) await adjudicate();

