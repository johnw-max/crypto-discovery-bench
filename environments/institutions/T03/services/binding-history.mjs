export function process(input, parents) {
  const state=new Map(),atEntry={};
  for(const [time,op,device,profile] of parents["device-events"].events){if(op==="bind")state.set(device,profile);
   else if(op==="entry")atEntry[time+"/"+device]=state.get(device)??null;}
  return {atEntry};
}
