export function process(input, parents) {
  return {rows:parents["batch-review"].rows,labExcluded:parents["production-filter"].laboratory,integrityFailures:parents["report-folders"].bad};
}
