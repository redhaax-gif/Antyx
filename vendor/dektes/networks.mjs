import {BlockList,isIP} from 'node:net'
import {readFileSync} from 'node:fs'

// Small operator-supplied prefix table, never fetched by the application.
export function networkLookup(rows=[]){
  if(!Array.isArray(rows)||rows.length>4096)throw Error('Table réseau invalide')
  const rules=rows.map(({cidr,source,date,asn,operator,region,zone,languages,type})=>{
    const [ip,bits,...extra]=String(cidr).split('/')
    const family=isIP(ip)
    if(!family||extra.length||!/^\d{1,3}$/.test(bits)||+bits>(family===4?32:128))throw Error('CIDR invalide')
    if(![source,date,operator,region,zone,type].every(x=>typeof x==='string'&&x.trim()&&x.length<=100)||
      !/^\d{4}-\d{2}-\d{2}$/.test(date)||new Date(date).toISOString().slice(0,10)!==date||
      !Number.isInteger(asn)||asn<1||asn>4294967295||
      !Array.isArray(languages)||!languages.length||languages.length>24||!languages.every(x=>typeof x==='string'&&/^[a-z]{2,3}$/.test(x)))throw Error('Données réseau invalides')
    const timezone=new Intl.DateTimeFormat('fr',{timeZone:zone}).resolvedOptions().timeZone
    const list=new BlockList()
    list.addSubnet(ip,+bits,'ipv'+family)
    return {family,bits:+bits,list,value:{source,date,asn,operator,region,zone:timezone,languages,type}}
  }).sort((a,b)=>b.bits-a.bits)
  return address=>{
    const family=isIP(address)
    if(!family)return null
    return rules.find(r=>r.family===family&&r.list.check(address,'ipv'+family))?.value??null
  }
}
export const loadNetworks=path=>path?JSON.parse(readFileSync(path,'utf8')):[]
