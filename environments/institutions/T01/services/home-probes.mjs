export function process(input, parents) {
  return {entries:input.context.probeLog.filter(r=>r[2]==="household_probe")};
}
