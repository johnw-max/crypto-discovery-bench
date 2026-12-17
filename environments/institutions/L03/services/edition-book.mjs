export function process(_,p) {
  const tickets=p["issued-tickets"], current={};
  for(const row of tickets.editions) {
    const id=JSON.stringify(row.slice(0,4));current[id]=Math.max(current[id]??0,row[4]);
  }
  return {requests:tickets.requests.map(([request,day,line,train,ticket,edition,depart])=>({
    request,key:[day,line,train,ticket,edition],line,depart, latest:current[JSON.stringify([day,line,train,ticket])]??null
  }))};
}
