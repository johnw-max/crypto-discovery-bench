export function process(_,p) {
  const pass=p["dispatch-pass"], old=p["shelf-book"].active;
  return {old, mayStart:old===null && pass.serial===1,
    nextEdition:Array.isArray(old) && pass.item===old[0] && pass.pass===old[1] && pass.serial===old[2]+1};
}
