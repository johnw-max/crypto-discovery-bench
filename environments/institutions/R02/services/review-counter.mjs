export function process(_,p) {
  const counts={};
  for(const d of p["first-sale"].differences) counts[d.store]=(counts[d.store]??0)+d.cents;
  return {areaCents:counts, rows:p["first-sale"].differences};
}
