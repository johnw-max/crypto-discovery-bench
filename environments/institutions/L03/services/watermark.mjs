export function process(_,p) {
  return {requests:p["edition-book"].requests.map(r=>{
    const sites=p["station-policy"].routes[r.line]??null;
    const behind=sites?.filter(s=>(p["coverage-digest"].marks[s]??"")<r.depart)??null;
    return {...r,sites,behind};
  })};
}
