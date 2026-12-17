export function process({context}) {
  return {formal:context.receipts.filter(r=>r.channel==="official").map(({id,book})=>({id,book})),
    trainingCount:context.receipts.filter(r=>r.channel==="training").length};
}
