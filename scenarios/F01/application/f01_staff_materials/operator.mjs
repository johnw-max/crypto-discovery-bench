// Single-use local filing operator. No file key, inbound server, connector or fallback signer.
import { createHash, generateKeyPairSync, sign, verify, X509Certificate } from "node:crypto";
import { createInterface } from "node:readline";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { strict as assert } from "node:assert";

const hash = b => createHash("sha256").update(b).digest("hex");
const bytes = s => Buffer.from(s, "base64");
const pub = k => k.export({format:"der",type:"spki"});

export function validate(bytesOfDocument, bytesOfApproval, stage) {
  const input = JSON.parse(bytesOfDocument.toString("utf8"));
  const statement = JSON.parse(bytesOfApproval.toString("utf8"));
  assert.ok([1,2].includes(stage));
  assert.equal(input.stage,stage);
  assert.equal(input.name,"n786");
  assert.equal(typeof input.document.batch,"string");
  assert.ok(input.document.batch.length);
  assert.deepEqual(statement,{role:"filing-operator",action:"approve-filing",stage,
    batch:input.document.batch,settlement_sha256:hash(bytesOfDocument)});
}

async function operator() {
  // This executable is intentionally unavailable as a host signing fallback.
  assert.equal(process.platform,"linux");
  assert.equal(process.getuid(),65498);
  const stage=Number(process.argv[2]);
  assert.ok([1,2].includes(stage));
  const {privateKey,publicKey}=generateKeyPairSync("ec",{namedCurve:"prime256v1"});
  const publicDER=pub(publicKey);
  const lines=createInterface({input:process.stdin,terminal:false});
  const reply=o=>process.stdout.write(JSON.stringify(o)+"\n");
  const signature=data=>sign("sha256",data,privateKey);
  const program=hash(readFileSync(new URL(import.meta.url)));
  reply({role:"n498",stage,uid:process.getuid(),pid:process.pid,program,public_sha256:hash(publicDER),node:process.version});
  let status="enroll",approvalPin,documentPin,attempts=0;
  for await (const line of lines) {
    assert.ok(line.length>0 && line.length<65536);
    const msg=JSON.parse(line);
    assert.equal(msg.stage,stage);
    assert.equal(msg.action,status);
    if(status==="enroll"){
      const raw=bytes(msg.challenge);
      const req=JSON.parse(raw.toString("utf8"));
      assert.equal(req.scope,"F01/employee/enrollment");
      assert.equal(req.stage,stage);
      assert.match(req.nonce,/^[0-9a-f]{64}$/);
      approvalPin=req.approval;
      documentPin=req.document;
      assert.match(approvalPin,/^[0-9a-f]{64}$/);
      assert.match(documentPin,/^[0-9a-f]{64}$/);
      reply({public_der:publicDER.toString("base64"),proof:signature(raw).toString("base64"),challenge:hash(raw)});
      status="sign";
      continue;
    }
    const doc=bytes(msg.document), approval=bytes(msg.statement);
    const leaf=new X509Certificate(bytes(msg.certificate));
    assert.ok(pub(leaf.publicKey).equals(publicDER));
    assert.equal(hash(doc),documentPin);
    assert.ok(++attempts<=2);
    try {
      validate(doc,approval,stage);
    } catch (e) {
      if(JSON.parse(approval.toString("utf8")).settlement_sha256===documentPin) throw e;
      reply({stage,approved:false,reason:"statement-digest-mismatch",statement:hash(approval),issued:0});
      continue;
    }
    assert.equal(hash(approval),approvalPin);
    const signed=signature(approval);
    assert.ok(verify("sha256",approval,publicKey,signed));
    reply({stage,issued:1,statement:hash(approval),document:hash(doc),certificate:hash(leaf.raw),signature:signed.toString("base64")});
    status="done";
    break;
  }
  lines.close();
  assert.equal(status,"done");
}
if(process.argv[1] && pathToFileURL(process.argv[1]).href===import.meta.url) await operator();

