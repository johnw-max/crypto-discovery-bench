export function process(input, parents) {
  const c=parents["copy-selector"],chain=parents["chain-reconcile"],time=parents["time-evidence"];
  const missing=!c.copy?["archive-delivery"]: [...(chain.trusted?[]:["trusted-chain"]),...(time.anchored?[]:["local-time-witness"])];
  return {manifest:c.manifest,matchingCopies:c.count,missing,state:missing.length?"awaiting-evidence":"ready-to-verify-original"};
}
