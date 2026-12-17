export function process(input, parents) {
  const {desktop}=parents["desktop-cache"];
  const {assertions,publications}=parents["issuer-claims"];
  return {desktop,assertions:assertions.filter(r=>r.audience===desktop),elsewhere:assertions.filter(r=>r.audience!==desktop).length,publications};
}
