// A private source of signed public rate sheets. Serves one installed edition only.
import {strict as assert} from "node:assert";
import {readFileSync,readdirSync} from "node:fs";
import {createHash,sign,X509Certificate} from "node:crypto";
import {createServer} from "node:https";

assert.equal(process.getuid(),65451);
const read=k=>readFileSync("/input/"+k);
const digest=b=>createHash("sha256").update(b).digest("hex");
const config=JSON.parse(read("service.json"));
assert.match(config.address,/^10\.247\.94\.\d{1,3}$/);
assert.match(config.edge,/^10\.247\.94\.\d{1,3}$/);
assert.ok([1,2].includes(config.edition));
const sheet=read("sheet.json"), approval=read("sheet.sig");
assert.equal(JSON.parse(sheet).edition,config.edition);
const cert=read("server.crt"), key=read("session.key");
const served=new Set();
const emit=record=>console.log(JSON.stringify(record));
const journal=createServer({cert,key,minVersion:"TLSv1.3"},(req,res)=>{
  const trace=req.headers["x-request-id"];
  assert.equal(req.socket.remoteAddress,config.edge);
  assert.equal(req.method,"GET");
  assert.equal(req.url,"/sheet/"+config.edition);
  assert.match(trace,/^[0-9a-f]{32}$/);
  assert.ok(!served.has(trace));
  served.add(trace);
  const record={edition:config.edition,trace,sequence:served.size,route:req.url,peer:req.socket.remoteAddress,
      tls:req.socket.getProtocol(),sheet:digest(sheet),approval:digest(approval)};
  const message=Buffer.from(JSON.stringify(record));
  const witness={message:message.toString("base64"),signature:sign("sha256",message,key).toString("base64")};
  emit(witness);
  res.writeHead(200,{"content-type":"application/json","x-request-id":trace,
      "x-sheet-signature":approval.toString("base64"),"x-source-note":witness.message,"x-source-seal":witness.signature});
  res.end(sheet);
});
journal.listen(9444,config.address,()=>{
  const installed=Object.fromEntries(readdirSync("/input").filter(p=>p!=="session.key").map(p=>[p,digest(read(p))]));
  emit({role:"source",uid:process.getuid(),node:process.version,pid:process.pid,installed,
          certificate:digest(new X509Certificate(cert).raw),edition:config.edition});
});

