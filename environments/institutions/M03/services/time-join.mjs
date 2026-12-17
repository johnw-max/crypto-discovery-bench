export function process(input, parents) {
  const {marks,authority}=parents["time-register"];
  return {rows:parents["production-filter"].production.map(report=>{
  const same=marks.filter(r=>["batch","digest","version","scope"].every(k=>r[k]===report[k]));
  const hits=same.filter(r=>r.authority===authority&&r.at>=report.started&&r.state==="registered");
  return {batch:report.batch,validCount:hits.length,timestamp:hits.length===1,wrongScope:marks.filter(r=>r.batch===report.batch&&!same.includes(r)).length};})};
}
