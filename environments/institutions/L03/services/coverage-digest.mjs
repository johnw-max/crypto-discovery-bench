import {createHash} from "node:crypto";
export function process({index},p) {
  const book=p["station-merge"], marks=[];
  for(const [station,clock] of Object.entries(book.marks)) {
    const [h,m]=clock.split(":").map(Number);marks.push([station,h*60+m]);
  }
  const stationLines=marks.map(([station,min])=>JSON.stringify(station)+" "+String(min).padStart(4,"0")+"\n").sort().join("");
  const keyed=new Map();
  for(const row of book.entries) {
    const entry=[...row.ticket,row.station,row.id,row.book].map(field=>JSON.stringify(field)).join(" ")+"\n";
    keyed.set(entry,row);
  }
  const digest=createHash("sha512").update(stationLines+"\n"+[...keyed.keys()].sort().join("")).digest("hex");
  const minutes=marks.map(x=>x[1]);
  return {marks:book.marks, rows:[...keyed.values()], reliable:marks.length>0 && digest===index.coverage_sha512 &&
    index.distinct_ride_rows===keyed.size && index.duplicate_ride_rows===book.entries.length-keyed.size &&
    index.station_spread_minutes===Math.max(...minutes)-Math.min(...minutes)};
}
