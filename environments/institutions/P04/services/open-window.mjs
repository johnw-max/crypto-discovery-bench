export function process(_, {timeline,bulletin:b}) {
  return {eligible:timeline.rows.filter(r=>r.domain==="desk" && r.validMark===true && r.clock>=b.opening && r.clock<b.cutoff &&
    r.fields[0]===b.window && r.fields[1]===b.tender && r.fields[2]===b.edition), reliable:timeline.reliable};
}
