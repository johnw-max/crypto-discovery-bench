export function process(_,p) {
  return {scope:p["max-register"].scope,status:p["max-register"].actions.length===1 ? p["max-register"].actions[0] : null,
    conflicted:p["max-register"].actions.length>1, eastPort:p.policy.eastPort};
}
