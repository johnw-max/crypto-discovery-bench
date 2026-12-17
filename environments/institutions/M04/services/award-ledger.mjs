export function process(input, parents) {
  const rows = input.context.ledger ?? null;
  return { available: rows !== null, rows: (rows ?? []).filter(row => row.decision === "awarded") };
}
