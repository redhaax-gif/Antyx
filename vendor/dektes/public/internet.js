// Fixed endpoints. Never send the local report or an address supplied by the user.
function normalizedIP(s){
  if(typeof s!=='string'||s.length>45)return null
  if(/^\d{1,3}(\.\d{1,3}){3}$/.test(s)&&s.split('.').every(n=>Number(n)<=255&&String(Number(n))===n))return s
  if(s.includes(':')&&/^[a-f0-9:.]+$/i.test(s)){
    try{return new URL('http://['+s+']/').hostname.slice(1,-1)}catch{}
  }
  return null
}
const familyOf=ip=>ip?(ip.includes(':')?6:4):0
async function internetJSON(url,retry=true){
  try{
    const r=await fetch(url,{cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer',redirect:'error',signal:AbortSignal.timeout(retry?35000:25000)})
    if(!r.ok)return {failure:'HTTP '+r.status}
    const data=await r.json()
    const ip=normalizedIP(data.ip)
    return ip?{ip,data}:{failure:'Adresse non valide'}
  }catch(e){
    if(retry&&e.name==='TimeoutError')return internetJSON(url,false)
    return {failure:e.name==='TimeoutError'?'Délai dépassé après deux essais':'Connexion ou lecture impossible'}
  }
}
function describeRoute(put,observations,expected){
  const [v4,v6,dual,query,geo]=observations
  for(const [id,family,r] of [[1,4,v4],[2,6,v6]]){
    if(familyOf(r.ip)===family)put(id,r.ip,'visible')
    else put(id,'ipify · '+(r.failure||'Famille inattendue')+' · IPv'+family+' non confirmé','unknown')
  }
  if(dual.ip)put(3,'ipify double pile · IPv'+familyOf(dual.ip)+' reçue','info')
  else put(3,'ipify double pile · '+dual.failure,'unknown')
  const observed=ip=>familyOf(ip)===6?v6.ip:v4.ip
  const ref=expected||query.ip||geo.ip||dual.ip
  if(!ref||!observed(ref))put(124,'Pas de seconde observation de même famille','unknown')
  else{
    const match=observed(ref)===ref
    const name=expected?'IP attendue':(query.ip?'IPQuery':geo.ip?'ipapi.is':'ipify double pile')+' et ipify · cohérence seulement'
    put(124,name+(match?' · même adresse':' · adresses différentes'),match?'info':'visible')
  }
  const route=query.ip?query:geo
  if(!route.ip){
    for(const id of [12,13,14,54,55])put(id,'IPQuery · '+query.failure+' / ipapi.is · '+geo.failure,'unknown')
    return
  }
  const d=route.data,loc=d.location||d
  const source=(query.ip?'IPQuery':'ipapi.is')+' IPv'+familyOf(route.ip)
  const suffix=' · '+source+(observed(route.ip)&&observed(route.ip)!==route.ip?' · sortie différente d’ipify':'')
  const asn=d.isp?.asn||d.asn?.asn||d.asn
  const company=d.isp?.org||d.isp?.isp||d.company?.name||d.company
  const clean=x=>['string','number'].includes(typeof x)?String(x).slice(0,100):''
  const network=[clean(asn),clean(company)].filter(Boolean).join(' · ')
  put(12,(network||'AS inconnu')+suffix,network?'info':'unknown')
  const zone=clean(loc.timezone)
  const region=[clean(loc.state||loc.region),clean(loc.country),zone].filter(Boolean).join(' · ')
  put(13,(region||'Région inconnue')+suffix,region&&zone?'info':'unknown')
  const risk=d.risk
  const type=risk?[[risk.is_datacenter,'Centre de données'],[risk.is_vpn,'VPN'],[risk.is_proxy,'Proxy'],[risk.is_tor,'Tor'],[risk.is_mobile,'Mobile']].filter(x=>x[0]===true).map(x=>x[1]).join(', '):clean(d.company?.type)
  const classified=typeof risk?.is_datacenter==='boolean'
  const unavailable=query.ip?'Pas de classification':'IPQuery · '+(query.failure||'aucune donnée')+' / ipapi.is · type non fourni'
  put(14,(type?'Classification estimée · '+type:classified?'Centre de données non signalé · autre type inconnu':unavailable)+suffix,type||classified?'info':'unknown')
  try{
    if(!zone)throw Error()
    const ipZone=new Intl.DateTimeFormat('fr',{timeZone:zone}).resolvedOptions().timeZone
    const local=new Intl.DateTimeFormat().resolvedOptions().timeZone
    put(54,local+' / '+ipZone+(local===ipZone?' · concordants':' · différents')+suffix,'info')
  }catch{put(54,'Fuseau IP non comparable','unknown')}
  let country=clean(loc.country_code).toUpperCase()
  if(!territoryLanguages[country]&&loc.country){
    const names=new Intl.DisplayNames(['en'],{type:'region'})
    country=Object.keys(territoryLanguages).find(c=>names.of(c)===loc.country)
  }
  const langs=territoryLanguages[country],primary=navigator.language?.split('-')[0]
  if(primary&&langs?.length)put(55,primary+' / '+country+' · langue '+(langs.includes(primary)?'référencée':'non référencée')+' par le CLDR pour cette région','info')
  else put(55,'Correspondance régionale inconnue','unknown')
}
function dnsSample(){
  const key=crypto.getRandomValues(new Uint32Array(1))[0].toString(16).padStart(8,'0')
  const host=key+'.test.dnscheck.tools'
  return new Promise(resolve=>{
    const ips=new Set(),counts={A:0,AAAA:0}
    let ws,timer,settled=false,sampleComplete=false
    const abort=new AbortController()
    function finish(){
      if(settled)return
      settled=true
      clearTimeout(timer)
      abort.abort()
      ws?.close()
      resolve({ips:[...ips].sort(),counts})
    }
    // Allow for a slow TLS handshake before starting the observation window.
    timer=setTimeout(finish,35000)
    try{
      ws=new WebSocket('wss://ws.dnscheck.tools/watch/'+key)
      ws.onopen=()=>{
        if(settled)return
        clearTimeout(timer)
        timer=setTimeout(finish,22000)
        fetch('https://'+host+'/',{mode:'cors',credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer',redirect:'error',signal:abort.signal}).catch(()=>{})
      }
      ws.onmessage=e=>{
        if(settled)return
        try{
          const q=JSON.parse(e.data)
          if(q.qname.toLowerCase().replace(/\.$/,'')!==host||!Object.hasOwn(counts,q.qtype))return
          const ip=normalizedIP(q.remoteIp)
          if(!ip)return
          ips.add(ip)
          counts[q.qtype]++
          if(counts.A&&counts.AAAA&&!sampleComplete){
            sampleComplete=true
            clearTimeout(timer)
            timer=setTimeout(finish,2500)
          }
        }catch{}
      }
      ws.onerror=ws.onclose=finish
    }catch{finish()}
  })
}
async function scanDNS(put,reference){
  const [a,b]=await Promise.all([dnsSample(),dnsSample()])
  const ips=[...new Set([...a.ips,...b.ips])]
  if(!ips.length){
    for(const id of [4,5,6])put(id,'dnscheck.tools · aucune observation DNS confirmée','unknown')
    return
  }
  put(4,ips.join(' · '),'visible')
  put(5,'dnscheck.tools · A '+(a.counts.A+b.counts.A)+' · AAAA '+(a.counts.AAAA+b.counts.AAAA)+' · requêtes observées','info')
  if(reference){
    const match=ips.every(ip=>ip===reference)
    put(6,match?'Résolveur attendu observé':'Un autre résolveur a été observé',match?'info':'visible')
  }else if(a.ips.length&&b.ips.length){
    put(6,'Deux résolutions · ensembles '+(a.ips.join()===b.ips.join()?'identiques':'différents')+' · aucune politique renseignée','info')
  }else put(6,'Seconde résolution non confirmée','unknown')
}
async function stunSample(){
  let peer,timer
  try{
    peer=new RTCPeerConnection({iceServers:[{urls:'stun:stun.cloudflare.com:3478'}]})
    const result=new Promise(resolve=>{
      timer=setTimeout(()=>resolve(null),20000)
      peer.onicecandidate=({candidate:c})=>{
        if(!c)resolve(null)
        else if(c.type==='srflx'&&c.protocol==='udp'&&normalizedIP(c.address))resolve(normalizedIP(c.address))
      }
    })
    peer.createDataChannel('diagnostic')
    await peer.setLocalDescription(await peer.createOffer())
    return await result
  }catch{return null}
  finally{clearTimeout(timer);peer?.close()}
}
async function scanInternet(put,expected,withSTUN){
  const urls=['https://api.ipify.org?format=json','https://api6.ipify.org?format=json','https://api64.ipify.org?format=json','https://api.ipquery.io/?format=json','https://api.ipapi.is/']
  const [observations,srflx]=await Promise.all([Promise.all(urls.map(url=>internetJSON(url))),withSTUN?stunSample():null])
  describeRoute(put,observations,expected)
  if(withSTUN){
    if(!srflx){
      put(10,'Cloudflare STUN · aucune adresse réflexive confirmée','unknown')
      put(11,'UDP vers STUN non confirmé','unknown')
    }else{
      const http=observations[familyOf(srflx)===6?1:0].ip
      put(10,srflx+' · '+(!http?'IP HTTPS indisponible':http===srflx?'identique à HTTPS':'différente de HTTPS'),'visible')
      put(11,'Réponse STUN reçue en UDP via WebRTC','info')
    }
  }
}
