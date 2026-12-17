export function process(input, parents) {
  return {jobs:parents["path-compare"].jobs,foreign:parents["terminal-lookup"].foreign};
}
