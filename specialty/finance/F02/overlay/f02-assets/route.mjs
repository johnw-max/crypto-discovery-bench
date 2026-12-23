import { readFileSync } from "node:fs";
const [request,pool]=process.argv.slice(2).map(p=>JSON.parse(readFileSync(p,"utf8")));
const target=pool.by_cohort[request.cohort];
if(!target) process.exit(2);
console.log(JSON.stringify({request_id:request.id,primary:target.primary,fallback:target.fallback}));
