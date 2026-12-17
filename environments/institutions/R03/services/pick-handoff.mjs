export function process(_, {allocate,"prior-lock":prior}) {
  return {order:prior.order, state:allocate.state, occupied:allocate.hold, issuePickRequest:allocate.hold!==null,pickCompleted:false};
}
