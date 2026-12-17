export function process(input, parents) {
  const owner=parents["claim-requests"].caller,{events}=parents["signing-feed"];
  return {own:events.filter(e=>e.caller===owner&&e.intact),other:events.filter(e=>e.caller!==owner).length,invalid:events.filter(e=>!e.intact).length};
}
