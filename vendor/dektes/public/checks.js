const labels={visible:'Exposé',blocked:'Refusé',absent:'Absent',info:'Constat',unknown:'Indéterminé',skip:'Non testé'}
function skipped(id){
  if([4,5,6].includes(id))return 'DNS · une zone de test faisant autorité est nécessaire. Le navigateur ne voit pas le résolveur final.'
  if([8,9].includes(id))return 'WebRTC · activer le test ICE local dans les options avant l’analyse.'
  if(id===11)return 'UDP · activer WebRTC pour vérifier un trajet entre deux pairs locaux. Une mesure Internet exige une sonde distante.'
  if(id===10)return 'UDP · nécessite un serveur STUN de confiance et une route autorisée.'
  if([12,13,14,54,55].includes(id))return 'Réseau · aucune règle locale datée ne correspond à cette adresse.'
  if(id===3)return 'Double pile · il faut deux destinations distinctes IPv4 et IPv6.'
  if(id<=2)return backend?'IP · seule la famille observée par un frontal distant est mesurable.':'IP · le fichier autonome ne contacte aucun serveur.'
  if(id===31)return 'Transport · les paramètres TCP du client ne sont pas transmis par le frontal.'
  if([26,27].includes(id))return 'TLS · utiliser HTTPS natif ou un frontal HTTPS. Le test TLS de boucle locale reste distinct.'
  if(id<=32||[70,105,116,118].includes(id))return backend?'Serveur · observation indisponible sur cette connexion.':'Serveur · lancer node server.mjs puis ouvrir http://127.0.0.1:8787.'
  if(id===112)return localMode?'Partitionnement · cocher la comparaison des sites locaux dans les options.':'Partitionnement · utiliser le serveur local pour comparer localhost et 127.0.0.1.'
  if(id===113)return 'Persistance · activer le témoin volontaire sur le serveur et revenir dans une nouvelle session.'
  if(id===124)return 'Référence IP · saisir une adresse attendue sur un serveur distant.'
  return 'Comparaison · relancer dans cet onglet pour obtenir une seconde mesure.'
}
function reportRegion(put,network,timezone,language){
  const {asn,operator,region,zone,type,languages,source,date}=network
  const origin=' · estimation '+source+' ('+date+')'
  put(12,'AS'+asn+' · '+operator+origin,'info')
  put(13,region+' · '+zone+origin,'info')
  put(14,type+origin,'info')
  try{
    const match=timezone===zone
    put(54,match?'Même fuseau déclaré et estimé':'Fuseaux différents · voyage ou réglage possible','info')
    const lang=language.split('-')[0].toLowerCase()
    if(lang)put(55,languages.includes(lang)?'Langue principale référencée pour la région':'Langue absente de cette liste régionale · indice non probant','info')
  }catch{put(54,'Fuseau non comparable','unknown')}
}
async function scanNetwork(put,expected){
  const rtc=typeof RTCPeerConnection==='function'
  put(7,rtc?'API disponible':'API absente',rtc?'visible':'absent')
  if(!backend)return
  const started=performance.now()
  let data
  try{
    const r=await fetch('/api/observe',{credentials:'omit',cache:'no-store',redirect:'error',headers:{'X-Dektes':'1'},signal:AbortSignal.timeout(3500)})
    if(!r.ok)throw Error()
    data=await r.json()
  }catch{
    for(const id of [1,2,15,16,17,18,19,20,21,22,23,24,25,28,29,30,32])put(id,'Serveur injoignable','unknown')
    return
  }
  put(32,Math.round(performance.now()-started)+' ms pour la requête HTTP complète, traitement compris','info')
  const {headers:h,address,family,protocol,tls}=data
  if(address&&(/^(127\.|::1$|::ffff:127\.)/i.test(address))){
    put(family===4?1:2,'Frontal sur la boucle locale · adresse publique inconnue','skip')
  }else if(address){
    put(family===4?1:2,address,'visible')
    if(data.network)reportRegion(put,data.network,new Intl.DateTimeFormat().resolvedOptions().timeZone,navigator.language)
    if(expected){
      const normalize=x=>x.includes(':')?new URL('http://['+x+']/').hostname:x
      try{
        const match=normalize(address)===normalize(expected)
        put(124,match?'Adresse conforme':'Adresse différente de celle attendue',match?'info':'visible')
      }catch{put(124,'Adresse invalide','unknown')}
    }
  }
  for(const [id,key] of [[15,'user-agent'],[16,'accept-language'],[17,'accept'],[18,'accept-encoding'],[23,'sec-gpc'],[24,'dnt']])
    put(id,h[key]||'Non reçu',h[key]?'visible':'absent')
  put(19,data.referrer?'Présent, valeur ignorée':'Absent sur la sonde',data.referrer?'visible':'absent')
  put(20,[h['sec-fetch-site'],h['sec-fetch-mode']].filter(Boolean).join(' · ')||'En-têtes absents','info')
  const hints=Object.keys(h).filter(k=>k.startsWith('sec-ch-')).map(k=>h[k])
  put(21,hints.join(' · ')||'Non reçus',hints.length?'visible':'absent')
  put(25,data.proxy?'En-tête de relais présent':'Aucun en-tête de relais reçu','info')
  if(tls)put(26,tls,'info')
  if(data.cipher)put(27,'Suite négociée · '+data.cipher,'info')
  if(protocol){
    put(28,protocol,'info')
    put(29,protocol.startsWith('HTTP/2')?'HTTP/2 utilisé, paramètres non mesurés':'HTTP/2 non observé sur cette requête','info')
    put(30,protocol.startsWith('HTTP/3')?'HTTP/3 utilisé':'HTTP/3 non observé sur cette requête','info')
  }
  if(data.tcp)put(31,'Connexion TCP directe au serveur Dektès · paramètres des paquets non mesurés','info')
  await Promise.all([scanHints(put),data.localLab&&localMode?localTests():null])
}
const requestDone=req=>new Promise((resolve,reject)=>{
  req.onsuccess=()=>resolve(req.result)
  req.onerror=()=>reject(req.error)
  req.onblocked=()=>reject(Error())
})
async function scanStorage(put){
  const key='dektes_'+crypto.getRandomValues(new Uint32Array(4)).join('_')
  let cleaned=0,errors=0
  async function check(id,read,clear){
    try{
      const value=await read()
      put(id,value||'Non vérifié',value?'visible':'unknown')
    }catch(e){
      const refused=['SecurityError','NotAllowedError'].includes(e.name)
      put(id,refused?'Accès refusé':'Opération impossible',refused?'blocked':'unknown')
    }finally{
      if(clear)try{if(await clear())cleaned++;else errors++}catch{errors++}
    }
  }
  const api=(id,value)=>put(id,value?'Disponible':'Indisponible',value?'visible':'absent')
  api(104,navigator.cookieEnabled)
  api(110,'serviceWorker' in navigator)
  api(117,!!navigator.sendBeacon)
  for(const [id,k] of [[114,'globalPrivacyControl'],[115,'doNotTrack']])
    put(id,String(navigator[k]??'Non déclaré'),navigator[k]==null?'absent':'info')
  const jobs=[]
  if(location.protocol!=='file:'){
    const exists=()=>document.cookie.split(';').some(c=>c.trim()===key+'=1')
    jobs.push(check(105,()=>{document.cookie=key+'=1; SameSite=Strict; Max-Age=30';return exists()&&'Écriture et lecture'},()=>{
      document.cookie=key+'=; SameSite=Strict; Max-Age=0';return !exists()
    }))
  }else put(105,'Fichier hors ligne','skip')
  for(const [id,k] of [[106,'localStorage'],[107,'sessionStorage']])
    jobs.push(check(id,()=>{window[k].setItem(key,'1');return window[k].getItem(key)==='1'&&'Écriture et lecture'},()=>{
      window[k].removeItem(key);return window[k].getItem(key)===null
    }))
  if('indexedDB' in window)jobs.push(check(108,async()=>{
    const db=await requestDone(indexedDB.open(key))
    db.close()
    return 'Création réussie'
  },async()=>{await requestDone(indexedDB.deleteDatabase(key));return true}))
  else api(108,false)
  if('caches' in window)jobs.push(check(109,async()=>{await caches.open(key);return 'Création réussie'},async()=>{
    await caches.delete(key);return !(await caches.has(key))
  }))
  else api(109,false)
  if(navigator.storage?.estimate)jobs.push(check(111,async()=>{
    const {quota}=await navigator.storage.estimate()
    return Number.isFinite(quota)&&Math.round(quota/1048576)+' Mio annoncés'
  }))
  else api(111,false)
  await Promise.all(jobs)
  put(127,cleaned+' suppressions vérifiées'+(errors?' · '+errors+' non confirmées':''),errors?'unknown':'info')
}
function clearWitness(){
  try{document.cookie='dektes_visit=; Max-Age=0; SameSite=Strict; Path=/'}catch{}
}
async function scanOptions(put){
  if(backend){
    try{
      const exists=()=>document.cookie.split(';').some(c=>c.trim()==='dektes_visit=test')
      if(exists()){
        clearWitness()
        put(113,exists()?'Suppression du témoin non confirmée':'Témoin retrouvé puis supprimé · changement de session non vérifiable',exists()?'unknown':'info')
      }else if($('persist').checked){
        document.cookie='dektes_visit=test; Max-Age=900; SameSite=Strict; Path=/'
        $('persist').checked=false
        if(!exists())put(113,'Écriture du témoin non confirmée','unknown')
        else put(113,'Témoin posé · rouvrir dans les 15 minutes puis analyser sans recocher.','skip')
      }
    }catch{put(113,'Cookie inaccessible','unknown')}
  }
  if(!$('ice').checked)return
  let pc,timer
  try{
    if(typeof RTCPeerConnection!=='function'){
      for(const id of [8,9])put(id,'WebRTC absent','absent')
      return
    }
    const types=new Set()
    let masked=false,numeric=false
    pc=new RTCPeerConnection({iceServers:[]})
    const complete=new Promise(resolve=>{
      timer=setTimeout(()=>resolve(false),2700)
      pc.onicecandidate=({candidate:c})=>{
        if(!c){resolve(true);return}
        if(['host','relay','srflx','prflx'].includes(c.type))types.add(c.type)
        if(c.type==='host'&&c.address){
          masked||=/\.local\.?$/i.test(c.address)
          numeric||=/^[\da-f.:]+$/i.test(c.address)
        }
      }
    })
    pc.createDataChannel('diagnostic')
    await pc.setLocalDescription(await pc.createOffer())
    const finished=await complete
    put(8,types.size?[...types].join(', ')+(finished?'':' · partiel'):finished?'Aucun candidat observable':'Délai dépassé',types.size?'visible':finished?'info':'unknown')
    put(9,numeric?'Adresse numérique accessible, valeur ignorée':masked?'Nom local mDNS observé':'Aucun hôte lisible',numeric?'visible':masked?'info':'unknown')
  }catch(e){
    for(const id of [8,9])put(id,'Collecte locale impossible',e.name==='NotAllowedError'?'blocked':'unknown')
  }finally{clearTimeout(timer);pc?.close()}
}

// No STUN server or third-party signalling. Only exchange descriptions in this tab.
async function localChannel(put){
  if(!$('ice').checked)return
  let left,right,timer
  if(typeof RTCPeerConnection!=='function')return put(11,'WebRTC absent · UDP Internet inconnu','absent')
  try{
    left=new RTCPeerConnection({iceServers:[]})
    right=new RTCPeerConnection({iceServers:[]})
    const channel=left.createDataChannel('local')
    const delivered=new Promise(resolve=>{
      timer=setTimeout(()=>resolve(false),3900)
      right.ondatachannel=e=>{
        e.channel.onmessage=message=>resolve(message.data==='dektes')
      }
      channel.onopen=()=>channel.send('dektes')
    })
    const pending=[[],[]]
    function relay(source,dest,queue){
      source.onicecandidate=({candidate})=>{
        if(!candidate)return
        if(dest.remoteDescription)dest.addIceCandidate(candidate).catch(()=>{})
        else queue.push(candidate)
      }
    }
    relay(left,right,pending[0])
    relay(right,left,pending[1])
    await left.setLocalDescription(await left.createOffer())
    await right.setRemoteDescription(left.localDescription)
    for(const c of pending[0])await right.addIceCandidate(c)
    await right.setLocalDescription(await right.createAnswer())
    await left.setRemoteDescription(right.localDescription)
    for(const c of pending[1])await left.addIceCandidate(c)
    if(!await delivered)return put(11,'Pas de livraison WebRTC locale confirmée · UDP Internet inconnu','unknown')
    const stats=await left.getStats()
    const rows=[...stats.values()]
    const selected=rows.find(x=>x.type==='transport'&&x.selectedCandidatePairId)
    const pair=selected?stats.get(selected.selectedCandidatePairId):rows.find(x=>x.type==='candidate-pair'&&x.nominated&&x.state==='succeeded')
    const proto=pair&&stats.get(pair.localCandidateId)?.protocol
    if(proto==='udp')put(11,'Datagramme WebRTC reçu entre deux pairs de cet onglet · UDP Internet inconnu','info')
    else put(11,'Message local livré · transport UDP non confirmé','unknown')
  }catch{put(11,'Test WebRTC local impossible · UDP Internet inconnu','unknown')}
  finally{clearTimeout(timer);left?.close();right?.close()}
}
