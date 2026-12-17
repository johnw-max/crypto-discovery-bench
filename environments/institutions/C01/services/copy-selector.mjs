export function process(input, parents) {
  const target=parents["restore-ticket"];const matches=parents["archive-intake"].copies.filter(r=>r.product===target.product);
  return {manifest:target.version,count:matches.length,copy:matches.length===1&&matches[0].intact?matches[0]:null};
}
