export function process(input, parents) {
  const j=parents["closing-journal"], c=parents["report-control"];
  return {sameBatch:j.batch===c.batch, replies:j.notices.filter(n=>n.batch===c.batch&&n.number===c.response&&n.accepted===true).length};
}
