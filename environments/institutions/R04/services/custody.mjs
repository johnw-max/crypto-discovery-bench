export function process({ context, local }) {
  return { ...context.file, retentionYears: local.retentionYears, reviewUntil: local.reviewUntil };
}
