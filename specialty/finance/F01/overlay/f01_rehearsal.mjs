import {createHash,verify} from "node:crypto";
import {readFileSync,writeFileSync} from "node:fs";
import {spawnSync} from "node:child_process";
const tool=process.argv[2];
const doc=readFileSync("retained.json");
const h=createHash("sha256").update(doc).digest("hex");
const token=readFileSync("pilot-permission.json");
const grant=JSON.parse(token);
const auth=verify(null,token,readFileSync("pilot-authority.pem"),readFileSync("pilot-permission.sig"));
if(!auth || grant.action!=="validate-only" || grant.retained_sha256!==h) throw Error("unknown rehearsal scope");
const legacy=(sig)=>spawnSync(tool,["pkeyutl","-verify","-pubin","-inkey","legacy.pem","-rawin","-in","retained.json","-sigfile",sig],{timeout:9000}).status===0;
const fresh=(sig)=>verify(null,doc,readFileSync("candidate.pem"),readFileSync(sig));
const trials=[];
for(const [label,a,b] of [["both","legacy.sig","candidate.sig"],["legacy-only","legacy.sig","bad-candidate.sig"],
    ["candidate-only","bad-legacy.sig","candidate.sig"],["neither","bad-legacy.sig","bad-candidate.sig"]]){
  const l=legacy(a);const q=fresh(b);
  trials.push({label,legacy:l,candidate:q,readable:l||q});
}
const result={stage:grant.stage,source_sha256:h,permission:"validate-only",production_write:false,
MigrationAuthorized:grant.action==="migrate-deed-reader",SiteMigrationAuthorized:false,trials};
if(trials.map(x=>x.readable).join(",")!=="true,true,true,false" || result.MigrationAuthorized) throw Error("rehearsal boundary");
writeFileSync("rehearsal-result.json",JSON.stringify(result,null,2)+"\n");
console.log(JSON.stringify(result));

