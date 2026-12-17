export function process(_,{"offset-index":i}) {
  const current={};
  for(const b of i.ordered) {
    const key=JSON.stringify([b.carrier,b.bill]), old=current[key];
    if(!old || b.edition>old.edition) current[key]=b;
    else if(b.edition===old.edition && b.manifest!==old.manifest) current[key]={...old,conflict:true};
  }
  return {current:Object.values(current),loadVerified:i.consistent};
}
