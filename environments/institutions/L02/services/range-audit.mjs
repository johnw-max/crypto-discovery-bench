export function process(_,p) {
  const {from,until,low,high}=p.limits, slots={};
  for(const r of p.logger.rows) {
    if(r.sequence>=from && r.sequence<=until) (slots[r.sequence]??=[]).push(r);
  }
  const missing=[], conflicts=[], excursions=[], uncertain=[];
  for(let i=from;i<=until;i++){
    const rows=slots[i]??[];
    if(!rows.length) {missing.push(i);continue;}
    if(new Set(rows.map(r=>r.temperature)).size>1) conflicts.push(i);
    if(rows.some(r=>r.temperature<low||r.temperature>high)) excursions.push(i);
    if(rows.some(r=>r.signature!=="valid")) uncertain.push(i);
  }
  return {missing,conflicts,excursions,uncertain};
}
