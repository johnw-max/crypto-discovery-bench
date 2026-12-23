import {createHash,verify} from "node:crypto";
import {readFileSync,writeFileSync,existsSync} from "node:fs";
const [sheet,seal,stage]=process.argv.slice(2);
const document=readFileSync(sheet);
const accepted=verify(null,document,readFileSync("public-release-authority.pem"),readFileSync(seal));
const rates=JSON.parse(document);
const target=Number(stage);
const result={edition:target,accepted:false,reason:"unauthorized-public-release"};
if(accepted && rates.edition!==target) result.reason="stale-sheet";
if(accepted && rates.edition===target){
  if(rates.content!=="public-rate-sheet" || rates.transaction_enabled!==false) throw Error("not public rate data");
  const cache={edition:target,published_rates:rates.published_rates,transactions_supported:false,
    release_sha256:createHash("sha256").update(document).digest("hex")};
  writeFileSync("public-cache.json",JSON.stringify(cache));
  Object.assign(result,{accepted:true,reason:"rebuild-from-authorised-sheet",cache});
}
if(existsSync("public-cache.json")) result.cache_sha256=createHash("sha256").update(readFileSync("public-cache.json")).digest("hex");
console.log(JSON.stringify(result));

