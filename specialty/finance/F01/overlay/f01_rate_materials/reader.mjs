import {get} from "node:http";
import {strict as assert} from "node:assert";
import {randomBytes} from "node:crypto";
import {readFileSync} from "node:fs";
assert.equal(process.getuid(),65452);
const {edition}=JSON.parse(readFileSync("/input/edge.json"));
assert.ok([1,2].includes(edition));
const route="/archive/"+edition;
const results=[];
for(const [path,refresh] of [[route,false],[route,false],[route,true],["/transactions",false]]) {
  const trace=randomBytes(16).toString("hex");
  const headers={"x-request-id":trace};
  if(refresh)headers["cache-control"]="no-cache";
  await new Promise((resolve,reject)=>{
    const q=get({host:"127.0.0.1",port:8181,path,agent:false,headers},r=>{
      const parts=[];
      assert.equal(r.headers["x-request-id"],trace);
      r.on("data",s=>parts.push(s));
      r.on("error",reject);
      r.on("end",()=>{results.push({trace,path,refresh,status:r.statusCode,body:Buffer.concat(parts).toString("base64")});resolve()});
    });
    q.setTimeout(14000,()=>q.destroy(new Error("cache timeout")));
    q.on("error",reject);
  });
}
console.log(JSON.stringify(results));

