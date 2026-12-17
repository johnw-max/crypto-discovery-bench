export function process(input, parents) {
  return {postedTotal:parents["cycle-post"].knownPosted,postedUnquantified:parents["cycle-post"].missingPostedCount,posting:parents["cycle-post"].rows,
  late:parents["adjustment-path"].adjustments,...parents["billing-hold"],invalid:parents["sensor-intake"].bad};
}
