export function process(input, parents) {
  const { slot, verified, rejected } = parents["voucher-intake"];
  const live = verified.filter(row => row.domain === "live");
  const eligible = live.filter(row => row.at <= slot);
  return { slot, eligible, rejected, afterSlot: live.length - eligible.length, bench: verified.length - live.length };
}
