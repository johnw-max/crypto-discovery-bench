import {read,payload,requireIt,send} from './basis.mjs'
const catalog=payload(), editions=read('editions.json')
const output={}
for(const [product,[chain,witness]] of Object.entries(catalog)){
 const fields=editions[product]
 requireIt(fields&&chain>0&&witness>0,'missing edition')
 output[product]={product,chain,witness,...fields}
}
send(output)
