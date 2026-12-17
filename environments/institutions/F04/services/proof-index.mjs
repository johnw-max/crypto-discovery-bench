export function process(input, parents) {
  const slots=new Map();
  for(const e of parents["caller-split"].own){const k=JSON.stringify([e.document,e.profile]); slots.set(k,[...(slots.get(k)??[]),e.algorithm]);}
  return {slots:[...slots.entries()]};
}
