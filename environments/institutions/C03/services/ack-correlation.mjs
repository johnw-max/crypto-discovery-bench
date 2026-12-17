export function process(input, parents) {
  const scope=parents["local-scope"];
  return {rows:scope.assertions.map(r=>({...r,callback:parents["app-feed"].receipts.some(a=>a.desktop===scope.desktop&&a.assertion===r.assertion)})),offDesk:scope.elsewhere};
}
