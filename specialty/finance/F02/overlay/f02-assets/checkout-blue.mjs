import {readFileSync} from "node:fs";
const r=JSON.parse(readFileSync(process.argv[2],"utf8"));
const policy=JSON.parse(readFileSync(process.argv[3],"utf8"));
if(policy.side!=="blue" || r.cents<=0 || typeof r.id!=="string") process.exit(2);
console.log(JSON.stringify({side:"blue",request:r,forward:policy.active===true,outcome:policy.active===true?"forwarded":"not_active"}));
