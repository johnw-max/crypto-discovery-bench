export function run({booking,formal}){
 const old=booking.previous;
 const matching=formal.filter(x=>old&&JSON.stringify(x.book)===JSON.stringify(old));
 const previous=old&&old[0]===booking.item&&old[1]===booking.pass&&old[2]+1===booking.serial;
 const route=!booking.allowed?'refuse_pass':!old?(booking.serial===1?'reserve':'check_earlier_reservation'):
    previous&&matching.length===1?'replace_reservation':'keep_existing_reservation';
 return {booking,route,ref:route==='replace_reservation'?matching[0].id:null};
}
