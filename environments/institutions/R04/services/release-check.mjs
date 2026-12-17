export function process(_, parents) {
  const { decisions } = parents["desk-policy"];
  const item = parents["item-match"];
  return { evidence: Object.entries(decisions).filter(([, value]) => value === "confirmed").map(([role]) => role),
    missing: Object.keys(decisions).filter(role => decisions[role] !== "confirmed"), matches: item.sameCase && item.sameObject };
}
