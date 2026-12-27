;(async()=>{
  $('full').click()
  $('dnsLive').checked=$('stunLive').checked=antyxLive
  $('live').checked=antyxLive
  await scan()
  if(!current)return
  // Dektès verifies persistence and stability on a second pass in the same profile.
  const first=current
  await scan()
  if(first===current)return
  const rows=catalogue.map(({id})=>{
    const {state,value,proof}=current[id]
    const masked=[1,2,4,10].includes(id)&&state==='visible'
    if(antyxLive && [10,11].includes(id) && state==='unknown' && typeof RTCPeerConnection==='undefined')
      return ['unknown','WebRTC indisponible dans ce profil. Aucune mesure STUN possible.']
    return [proof?'lab':state,masked?'Adresse masquée':String(proof || value).slice(0,512)]
  })
  await fetch('/antyx/reference',{method:'POST',body:JSON.stringify(rows)})
})()
