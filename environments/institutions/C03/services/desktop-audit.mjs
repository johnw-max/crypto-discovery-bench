export function process(input, parents) {
  return {missingFromLocalCache:parents["cache-gap"].missing,appConfirmed:parents["assertion-gate"].valid,unresolved:parents["assertion-gate"].unresolved,offDesk:parents["ack-correlation"].offDesk};
}
