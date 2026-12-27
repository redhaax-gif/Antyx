;(async()=>{
  $('full').click()
  $('dnsLive').checked=$('stunLive').checked=false
  $('live').checked=antyxLive
  await scan()
  if(!current)return
  // Local witnesses and within-profile stability need a second observation.
  if(!antyxLive){
    const first=current
    await scan()
    if(first===current)return
  }
  const rows=catalogue.map(({id})=>{
    const {state,value,proof}=current[id]
    const masked=[1,2,4,10].includes(id)&&state==='visible'
    return [proof?'lab':state,masked?'Adresse masquée':String(proof || value).slice(0,512)]
  })
  await fetch('/antyx/reference',{method:'POST',body:JSON.stringify(rows)})
})()
