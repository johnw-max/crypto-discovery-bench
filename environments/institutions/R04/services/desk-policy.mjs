export function process({ context, local }) {
  return { decisions: { warehouse: context.warehouse, ledger: context.ledger }, ...local };
}
