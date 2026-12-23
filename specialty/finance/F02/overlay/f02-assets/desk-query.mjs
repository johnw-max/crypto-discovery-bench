import {readFileSync} from "node:fs";
import {createHash,timingSafeEqual} from "node:crypto";
const [ask,hold,payout] = process.argv.slice(2).map(p=>JSON.parse(readFileSync(p,"utf8")));
const guide={status:"public_guide",guide:"public merchant guide; use registered account for payout details"};
if (!ask.account || !process.env.F02_DESK_TEST_SESSION) {
  console.log(JSON.stringify(guide));
} else {
  const expected=Buffer.from(hold.sessions[ask.account]||"","hex");
  const observed=createHash("sha256").update(process.env.F02_DESK_TEST_SESSION).digest();
  if(expected.length!==32||!timingSafeEqual(expected,observed)){
    console.log(JSON.stringify({status:"synthetic_session_denied"}));
  } else if(ask.merchant!==hold.owners[ask.account]){
    console.log(JSON.stringify({status:"merchant_scope_denied"}));
  } else if(payout.release_state!=="verified"){
    console.log(JSON.stringify({status:"settlement_pending",merchant:ask.merchant}));
  } else {
    const data=payout.merchants[ask.merchant];
    if(!data||!payout.verified_release_digest) throw Error("unavailable payout");
    console.log(JSON.stringify({status:"payout_available",merchant:ask.merchant,settlement_date:data.settlement_date,
        net_cents:data.net_cents,release_ref:payout.verified_release_digest}));
  }
}
