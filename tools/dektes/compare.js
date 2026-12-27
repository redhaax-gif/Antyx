;(async()=>{
  $('live').disabled=true
  $('mode').textContent='Antyx · '+(antyxFiltered?'HTTPS filtré':'Hors ligne')
  $('intro').textContent='Comparaison en cours avec un Firefox standard sans interface. Les deux profils sont temporaires et isolés.'
  $('internet').hidden=!antyxFiltered
  $('stunLive').checked=false
  $('stunLive').disabled=true
  $('stunLive').parentElement.hidden=true
  $('dnsLive').checked=false
  $('dnsLive').parentElement.hidden=true
  $('dnsRef').parentElement.hidden=true
  $('internet').querySelector('small').textContent='ipify, IPQuery et ipapi.is verront votre IP de sortie uniquement si leurs domaines sont autorisés dans Antyx. Les tests DNS dynamiques et STUN sont indisponibles dans cette boîte.'
  $('run').disabled=$('reset').disabled=$('import').disabled=true
  let compared=false
  try{
    const response=await fetch('/antyx/reference')
    if(!response.ok)throw Error()
    base=parseReport(await response.text())
    compared=true
  }catch{}
  $('intro').textContent=(compared
    ? 'Firefox standard sans interface → Firefox durci. Les écarts portent sur les états des contrôles. L’affichage peut aussi influencer les résultats.'
    : 'Référence indisponible. Seul Firefox durci est analysé.')+
    ' Les deux profils sont isolés. '+(location.protocol==='http:'?'TLS local indisponible sans OpenSSL et certutil.':'')
  const intro=$('intro').textContent
  const toggle=$('live').onchange
  $('live').onchange=()=>{
    toggle()
    if(!$('live').checked)$('intro').textContent=intro
  }
  const reset=$('reset').onclick
  $('reset').onclick=()=>{
    reset()
    $('dnsLive').checked=$('stunLive').checked=false
    $('intro').textContent='Référence effacée. Les prochaines analyses porteront sur Firefox durci.'
    document.title='Dektès · Antyx'
  }
  $('run').disabled=$('reset').disabled=$('import').disabled=false
  if(!$('full').checked)$('full').click()
  await scan()
  document.title=current?'Dektès · '+(compared?'Comparaison':'Profil durci')+' · '+reduced(current).states.length+' · '+current[122].value+' · '+location.protocol.slice(0,-1).toUpperCase():'Dektès · Analyse interrompue'
})()
