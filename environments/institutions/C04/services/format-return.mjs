export function process(input, parents) {
  return {rejected:parents["terminal-lookup"].rows.filter(p=>!p.intact||!p.formatOk||!p.route||!p.connectionRecord).map(p=>p.batch)};
}
