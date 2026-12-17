export function process({context}) {
  const d=context.desk;
  return {batch:d.batch, reviewers:[...new Set(d.reviewers)], declared:d.declared, branch:d.book, format:d.format, current:d.production_format, instruction:d.instruction??null};
}
