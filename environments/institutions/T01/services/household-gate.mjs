export function process(input, parents) {
  const proofs=parents["restoration-probe"];return {regions:parents["regional-apply"].matches.map(row=>{
  const probe=proofs.measures.filter(h=>h.session===row.session).at(-1);
  return {region:row.region,offered:row.agreement,delivery:row.delivery,probeAt:probe?.at??null,
   state:!row.intact?"invalid_notice":row.delivery===null?"await_receipt":row.delivery!==row.policy?"policy_mismatch":
   !probe?"await_probe":!proofs.authorized.includes(row.session)?"await_authorization":"confirmed"};})};
}
