export function process(input, parents) {
  const r=parents["response-desk"]; return {available:r.replies===1, duplicate:r.replies>1};
}
