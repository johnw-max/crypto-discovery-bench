// Private cache for a single publication window. Only the local reader may ask for the public sheet.
import {strict as assert} from "node:assert";
import {readFileSync,readdirSync,writeFileSync,existsSync} from "node:fs";
import {createHash,verify,X509Certificate} from "node:crypto";
import {createServer} from "node:http";
import {get} from "node:https";
import {execFileSync} from "node:child_process";

assert.equal(process.getuid(),65452);
const read=k=>readFileSync("/input/"+k);
const digest=b=>createHash("sha256").update(b).digest("hex");
const cfg=JSON.parse(read("edge.json"));
assert.match(cfg.address,/^10\.247\.94\.\d{1,3}$/);
assert.match(cfg.edge,/^10\.247\.94\.\d{1,3}$/);
assert.ok([1,2].includes(cfg.edition));
const anchor=read("peer.crt"), cert=new X509Certificate(anchor);
const fresh=new Set();
const target="public-cache.json";
const emit=record=>console.log(JSON.stringify(record));
writeFileSync("public-release-authority.pem",read("public-release-authority.pem"));
assert.ok(!existsSync(target));
let count=0;
async function fetchSheet(trace) {
  const route="/sheet/"+cfg.edition;
  return await new Promise((resolve,reject)=>{
    const r=get({host:cfg.address,localAddress:cfg.edge,port:9444,servername:"rate-source.test",path:route,
        headers:{"x-request-id":trace},agent:false,ca:anchor,minVersion:"TLSv1.3",rejectUnauthorized:true},res=>{
      const stamps=res.headers;
      assert.equal(res.statusCode,200);
      assert.equal(stamps["x-request-id"],trace);
      assert.equal(res.socket.getProtocol(),"TLSv1.3");
      assert.equal(digest(res.socket.getPeerCertificate().raw),cfg.fingerprint);
      const parts=[];
      res.on("data",s=>parts.push(s));
      res.on("error",reject);
      res.on("end",()=>{
        const msg=Buffer.from(stamps["x-source-note"],"base64");
        assert.ok(verify("sha256",msg,cert.publicKey,Buffer.from(stamps["x-source-seal"],"base64")));
        const body=Buffer.concat(parts);
        const approval=Buffer.from(stamps["x-sheet-signature"],"base64");
        const receipt=JSON.parse(msg.toString("utf8"));
        assert.deepEqual(receipt,{edition:cfg.edition,trace,sequence:count+1,route,peer:cfg.edge,
             tls:"TLSv1.3",sheet:digest(body),approval:digest(approval)});
        writeFileSync("sheet.json",body);writeFileSync("sheet.sig",approval);
        const rebuilt=JSON.parse(execFileSync(process.execPath,["/input/cache.mjs","sheet.json","sheet.sig",String(cfg.edition)],{timeout:8000}));
        assert.equal(rebuilt.accepted,true);
        assert.equal(rebuilt.cache_sha256,digest(readFileSync(target)));
        ++count;
        resolve({source:digest(msg),edition:rebuilt.edition,verified:rebuilt.accepted,release:rebuilt.cache.release_sha256});
      });
    });
    r.setTimeout(6000,()=>r.destroy(new Error("source timeout")));
    r.on("error",reject);
  });
}
const edge=createServer(async(req,res)=>{
  const trace=req.headers["x-request-id"];
  assert.match(trace,/^[0-9a-f]{32}$/);
  assert.ok(!fresh.has(trace)); fresh.add(trace);
  const requested=req.headers["cache-control"]==="no-cache";
  const route=req.url;
  const eligible=req.method==="GET" && route==="/archive/"+cfg.edition;
  const before=count;
  const verified=eligible && (requested||!existsSync(target)) ? await fetchSheet(trace) : null;
  const answer=eligible?readFileSync(target):Buffer.alloc(0);
  const code=eligible?200:404;
  emit({trace,route,requested,status:code,before,after:count,verified,digest:digest(answer)});
  res.writeHead(code,{"x-request-id":trace,"content-type":"application/json"});
  res.end(answer);
});
edge.listen(8181,"127.0.0.1",()=>{
  const installed=Object.fromEntries(readdirSync("/input").map(p=>[p,digest(read(p))]));
  emit({role:"cache",uid:process.getuid(),node:process.version,pid:process.pid,installed,empty:!existsSync(target),edition:cfg.edition});
});

