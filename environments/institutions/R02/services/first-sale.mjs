export function process(_,p) {
  const {rows, loadAccepted}=p.collate, retained={...p["open-book"].retained}, differences=[];
  let posted=0;
  if (loadAccepted) for(const row of rows) {
    if(!Object.hasOwn(retained,row.serial)) {retained[row.serial]=row.sale;posted+=row.cents;}
    else if(retained[row.serial]!==row.sale) differences.push({serial:row.serial,extraSale:row.sale,store:row.store,cents:row.cents});
  }
  return {posted,retained,differences,loadAccepted};
}
