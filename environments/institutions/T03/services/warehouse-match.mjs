export function process(input, parents) {
  const binding=parents["binding-history"].atEntry, stock=parents["warehouse-ledger"].keys;
  return {rows:parents["entry-seal"].entries.map(r=>{const key=r.at+"/"+r.device;
  return {key,profile:r.profile,active:binding[key]??null,scopeOk:r.intact&&r.bindingAtEntry===r.profile&&binding[key]===r.profile,signed:stock.includes(key)};})};
}
