import {run,valid,requireThat as need,digest,bytes} from './basis.mjs'
run(({media,number})=>{
 const record=valid(media,'PAY-2022','PSS')
 need(record.series==='PAY-2022'&&record.number===number,'different-file')
 return {number,record:digest(bytes(media))}
})
