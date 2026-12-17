export function process(_,p) {
  const release=p["release-line"], slot=p["south-capacity"].slot;
  if(!p["route-key"].valid) return {state:"route_validation", hold:null};
  if(!release.released) return {state:"awaiting_origin_release", hold:null};
  return slot?.order===release.order ? {state:"held",hold:slot.ref} : {state:"awaiting_available_slot",hold:null};
}
