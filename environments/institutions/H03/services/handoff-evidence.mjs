export function process(_,p) {
  return { ...p["route-frame"], registeredNode:p["reply-desk"].registration?.current ?? null};
}
