const $=id=>document.getElementById(id)
const el=(tag,text='',cls='')=>{
  const node=document.createElement(tag)
  node.textContent=text
  node.className=cls
  return node
}
for(let i=0;i<32;i++){
  const ring=document.createElementNS('http://www.w3.org/2000/svg','ellipse')
  const r=17+i*4
  for(const [k,v] of Object.entries({rx:r,ry:r*(1.3-i*.022),fill:'none',stroke:i%6?'#88b6a6':'#ffbf73','stroke-width':i%6?.85:1.55,transform:'rotate('+(i*4-46)+')'}))ring.setAttribute(k,v)
  $('print').append(ring)
}
$('mode').textContent=backend?'Sonde serveur':'Analyse locale'
$('online').hidden=!backend
const localMode=backend&&document.body.dataset.hosted!=='yes'&&['http:','https:'].includes(location.protocol)&&['127.0.0.1','localhost'].includes(location.hostname)
const secondSite=localMode?location.protocol+'//'+(location.hostname==='localhost'?'127.0.0.1':'localhost')+':'+location.port:document.body.dataset.peer
$('partitionOption').hidden=!secondSite
$('extended').hidden=!backend
if(secondSite&&!localMode){
  $('partitionOption').lastChild.textContent=' Comparer le stockage avec '+secondSite+' dans une fenêtre temporaire.'
  $('extended').querySelector('small').append(' Le site témoin '+secondSite+' recevra également une requête.')
}
$('ipField').hidden=localMode
$('internet').hidden=!backend
$('live').checked=false
$('live').onchange=()=>{
  const active=$('live').checked
  $('liveOptions').hidden=!active
  if(active&&!$('full').checked)$('full').click()
  $('ipField').hidden=localMode&&!active
  if($('ipField').hidden)$('ip').value=''
  $('intro').textContent=active?'Mesurez les sorties de ce navigateur. Les adresses sont visibles à l’écran et exclues de l’export. Les vérifications locales sont présélectionnées. Faites deux passages pour comparer les résultats.':initialIntro
}

$('full').onchange=()=>{
  for(const name of ['ice','partition','persist'])$(name).checked=$('full').checked
}
for(const name of ['ice','partition','persist'])$(name).onchange=()=>{
  $('full').checked=['ice','partition','persist'].every(id=>$(id).checked)
}
if(localMode)$('mode').textContent='Diagnostic local'
if(localMode)$('intro').textContent='Analysez votre navigateur et testez les connexions de cette machine sans accès Internet. Les options permettent de vérifier WebRTC et le stockage entre deux sites locaux.'
else if(backend)$('intro').textContent='Comparez les données accessibles à une page et les en-têtes reçus par ce serveur. Les essais incluent une balise vide vers ce serveur. Les mesures du navigateur restent dans cet onglet.'
const initialIntro=$('intro').textContent
$('about').onclick=()=>$('help').showModal()
const groups=[...new Set(catalogue.map(x=>x.group))]
const fold=x=>x.normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase()
const valid=s=>typeof s==='string'&&Object.hasOwn(labels,s)
let current,base,changed=new Set(),showIP=true
const reduced=results=>({version:1,states:catalogue.map(({id})=>results[id].state)})
function parseReport(str){
  const r=JSON.parse(str)
  if(r?.version!==1||!Array.isArray(r.states)||r.states.length!==catalogue.length||!r.states.every(valid))throw Error()
  return Object.fromEntries(r.states.map((state,i)=>[i+1,{state}]))
}
function render(){
  const q=fold($('search').value.trim()),f=$('filter').value
  const root=$('list')
  const expanded=[...root.querySelectorAll('details[open]')].map(d=>d.id)
  root.replaceChildren()
  let total=0
  for(const [i,group] of groups.entries()){
    const rows=catalogue.filter(x=>x.group===group&&fold(x.name+' '+group+' '+x.note).includes(q)&&
      (!f||(f==='priority'?x.priority==='Prioritaire':f==='diff'?changed.has(x.id):current?.[x.id].state===f)))
    if(!rows.length)continue
    total+=rows.length
    const box=el('details','','family'),head=el('summary')
    box.id='g'+i
    box.open=!!(q||f)||expanded.includes(box.id)
    const seen=rows.filter(x=>current?.[x.id].state==='visible').length
    head.append(el('span',String(i+1).padStart(2,'0'),'num'),el('span',group),el('small',(current?seen+' exposé(s) / ':'')+rows.length))
    box.append(head)
    for(const x of rows){
      const d=el('details','','item'),s=el('summary'),v=current?.[x.id]
      d.id='c'+x.id
      d.open=expanded.includes(d.id)
      const sensitive=v&&[1,2,4,10].includes(x.id)&&v.state==='visible'
      s.append(el('span',x.name),el('span',sensitive&&!showIP?'Adresse masquée':v?.value??x.mode,'value'),el('em',v?.proof?'Labo seul':v?labels[v.state]:x.priority,v?.proof?'labOnly':v?.state))
      d.append(s)
      if(v?.proof)d.append(el('p','Laboratoire uniquement · '+v.proof,'proofNote'))
      if(changed.has(x.id))d.append(el('p','Changement · '+labels[base[x.id].state]+' → '+labels[v.state]+(base[x.id].state===v.state?' (valeur différente)':'')))
      if(changed.has(x.id)&&(showIP||![1,2,4,10].includes(x.id))&&base[x.id].value!==undefined)
        d.append(el('p','Première analyse · '+base[x.id].value))
      if(sensitive||([1,2,4,10].includes(x.id)&&base?.[x.id].state==='visible')){
        const toggle=el('button',showIP?'Masquer les adresses':'Afficher les adresses')
        toggle.onclick=()=>{showIP=!showIP;render()}
        d.append(toggle)
      }
      d.append(el('p',x.note))
      box.append(d)
    }
    root.append(box)
  }
  $('heading').textContent=(current?'Résultats':'Contrôles disponibles')+' · '+total
  if(!total)root.append(el('p','Aucun contrôle pour cette sélection.'))
}
$('search').oninput=render
$('filter').onchange=render
function summary(){
  $('balance').hidden=false
  const reasons=new Map()
  for(const {id,name} of catalogue){
    const row=current[id]
    if(row.state!=='skip')continue
    if(!reasons.has(row.value))reasons.set(row.value,[])
    reasons.get(row.value).push(name)
  }
  $('limits').hidden=!reasons.size
  $('limitTitle').textContent='Quelles mesures manquent pour ma connexion ?'
  $('reasons').replaceChildren()
  for(const [reason,names] of reasons){
    const entry=el('details')
    entry.append(el('summary',names.length+' · '+reason),el('p',names.join(' · ')))
    $('reasons').append(entry)
  }
  const findings=$('findings')
  findings.replaceChildren()
  function explain(id,message){
    const link=el('button',message+' →')
    link.onclick=()=>{
      $('filter').value=$('search').value=''
      render()
      const item=$('c'+id)
      item.parentNode.open=item.open=true
      item.firstChild.focus()
      item.scrollIntoView({block:'center'})
    }
    findings.append(link)
  }
  if(current[113].state==='skip'&&current[113].value.startsWith('Témoin posé'))
    explain(113,'Témoin prêt · relancez sous 15 minutes pour vérifier sa persistance')
  if(current[112].state==='unknown')explain(112,'Comparaison des sites locaux à vérifier')
  if(current[10].state==='visible'&&current[10].value.includes('différente'))explain(10,'Sorties WebRTC et HTTPS différentes')
  if(current[6].state==='visible')explain(6,'Résolveur différent de celui attendu')
  if(current[124].state!=='skip')explain(124,current[124].value)
  else if($('ip').value.trim())explain(124,'Adresse attendue non vérifiée')
  for(const id of [93,94,95]){
    if(current[id].state==='visible')explain(id,catalogue[id-1].name+' · permission déjà accordée')
  }
  if(current[127].state==='unknown')explain(127,'Nettoyage à vérifier')
  if(current[125].state==='visible')explain(125,$('live').checked?'Consulter les accès Internet':'Ressource tierce observée')
  if(backend&&current[15].state==='unknown')explain(15,'Sonde HTTP indisponible')
  if(current[15].state==='visible'&&navigator.userAgent!==current[15].value)
    explain(15,'Agent HTTP différent de celui lu dans la page')
  $('counts').replaceChildren()
  $('filter').length=2
  for(const [state,title] of Object.entries({...labels,diff:'Changements'})){
    if(state==='diff'&&!base)continue
    const n=state==='diff'?changed.size:Object.values(current).filter(x=>x.state===state).length
    $('filter').add(new Option(title,state))
    const b=el('button',(state==='skip'&&!$('proof').hidden?'Sans mesure réelle':title)+' · '+n,state)
    b.onclick=()=>{$('filter').value=$('filter').value===state?'':state;render()}
    $('counts').append(b)
  }
  $('delta').textContent=base?(base[33].value===undefined?'Comparaison des états importés.':'Comparaison avec la première analyse de cet onglet.')+' Les écarts ne prouvent pas un gain d’anonymat.':'Sélectionnez un état pour filtrer les résultats. Relancez pour comparer.'
}
async function repeatBrowser(put){
  const first=new Map()
  await scanBrowser((id,value,state)=>{
    first.set(id,{value,state})
    put(id,value,state)
  })
  await new Promise(resolve=>setTimeout(resolve,80))
  const second=new Map()
  await scanBrowser((id,value,state)=>second.set(id,{value,state}))
  let comparable=0,stable=0,visible=0,retained=0
  const changes=[]
  for(const [id,a] of first){
    const b=second.get(id)
    if(!b||[a.state,b.state].includes('unknown'))continue
    comparable++
    if(a.state===b.state&&a.value===b.value)stable++
    else changes.push(catalogue[id-1].name)
    if(a.state==='visible'){
      visible++
      if(b.state==='visible'&&a.value===b.value)retained++
    }
  }
  const scope=' · deux lectures immédiates dans cet onglet'
  put(119,stable+' mesures identiques sur '+comparable+scope+(changes.length?' · variations sur '+changes.join(', '):''),comparable?'info':'unknown')
  put(121,retained+' valeurs exposées identiques sur '+visible+scope,visible?'info':'unknown')
  put(123,comparable+' mesures comparables sur 35 du module navigateur'+scope,comparable===35?'info':'unknown')
}
async function scan(){
  if($('run').disabled)return
  const live=backend&&$('live').checked
  const dns=live&&$('dnsLive').checked,stun=live&&$('stunLive').checked
  const resolver=$('dnsRef').value.trim()
  if(dns&&resolver&&!normalizedIP(resolver)){
    $('status').textContent='Adresse de résolveur invalide.'
    return
  }
  const started=performance.now()
  const expected=$('ip').value.trim()
  if(expected&&!(/^[0-9a-f:.]+$/i.test(expected)&&(expected.includes(':')||(/^\d{1,3}(\.\d{1,3}){3}$/.test(expected)&&expected.split('.').every(x=>Number(x)<=255&&String(Number(x))===x))))){
    $('status').textContent='Vérifiez le format de l’adresse IP.'
    return
  }
  if(expected.includes(':')){
    try{new URL('http://['+expected+']/')}catch{
      $('status').textContent='Vérifiez le format IPv6.'
      return
    }
  }
  $('proof').hidden=true
  $('lab').hidden=true
  $('status').textContent=live?'Mesures Internet en cours… Jusqu’à 65 secondes sur une connexion lente.':'Analyse en cours…'
  $('ice').disabled=$('persist').disabled=true
  for(const id of ['run','reset','import','ip','partition','full','live','dnsLive','stunLive','dnsRef'])$(id).disabled=true
  try{
    const results={}
    const evidence={}
    const extended=backend&&$('ice').checked&&(!secondSite||$('partition').checked)
    let done=false
    const put=(id,value,state)=>{if(!done&&valid(state))results[id]={value:String(value),state,unconfirmed:value==='Erreur ou délai dépassé'}}
    let timer
    const tasks=[repeatBrowser,()=>scanMedia(put,{displayDetails:true}),scanStorage,scanNetwork,scanOptions,localChannel,...(backend?[scanProbes,scanPartition]:[])].map(fn=>Promise.resolve().then(()=>fn(put,expected)))
    if(extended&&!live)tasks.push(checkControls(evidence))
    const remote={}
    const record=(id,value,state)=>{remote[id]={value,state}}
    if(live)tasks.push(scanInternet(record,normalizedIP(expected),stun))
    if(dns)tasks.push(scanDNS(record,normalizedIP(resolver)))
    await Promise.race([Promise.allSettled(tasks),new Promise(resolve=>{timer=setTimeout(resolve,live?65000:9000)})])
    clearTimeout(timer)
    if(live){
      for(const id of [1,2,3,12,13,14,54,55,124,...(dns?[4,5,6]:[]),...(stun?[10,11]:[])]){
        const r=remote[id]
        if(r)put(id,r.value,r.state)
        else put(id,'Observation distante non reçue dans le délai','unknown')
      }
    }
    for(const {id} of catalogue)if(!results[id]){
      if((backend&&[15,16,17,18,19,20,21,23,24,25,70,116,118].includes(id))||id===7||(id>=33&&id<=103&&![54,55,70].includes(id))||(id>=104&&id<=117&&![112,113,116].includes(id))||[119,121,123,127].includes(id))
        put(id,'Erreur ou délai dépassé','unknown')
      else put(id,skipped(id),'skip')
    }
    const localWitness=secondSite?secondSite+'/partition':''
    const external=performance.getEntriesByType('resource').filter(e=>e.startTime>=started&&/^https?:/.test(e.name)&&new URL(e.name).origin!==location.origin&&e.name.split('#')[0]!==localWitness)
    put(125,external.length+' ressource(s) tierce(s) hors témoin de stockage dans Resource Timing',external.length?'visible':'info')
    const report=reduced(results)
    const clean=report.states.length===127&&report.states.every(valid)&&Object.keys(report).join(',')==='version,states'
    put(126,clean?'Structure vérifiée · version et 127 états uniquement':'Structure non vérifiée',clean?'info':'unknown')
    if(!base&&current)base=current
    changed.clear()
    if(base){
      let comparable=0
      for(let id=1;id<=118;id++){
        const a=base[id],b=results[id]
        if(a.state!==b.state||a.value!==undefined&&a.value!==b.value)changed.add(id)
        if(![a.state,b.state].some(x=>['skip','unknown'].includes(x)))comparable++
      }
      const raw=base[33].value!==undefined

      put(120,raw?([33,58,59,28].some(id=>changed.has(id))?'Navigateur, fenêtre, densité ou protocole différent':'Aucun écart de contexte détecté'):'États seuls, contexte non vérifiable','info')
      if(raw){
        const exposed=catalogue.filter(x=>x.id<=118&&base[x.id].state==='visible')
        const same=exposed.filter(x=>!changed.has(x.id)).length
        put(121,same+' valeurs exposées identiques sur '+exposed.length+' depuis la référence','info')
      }
      put(123,comparable+' contrôles interprétables des deux côtés sur 118','info')
    }
    const countState=s=>Object.values(results).filter(r=>r.state===s).length
    put(122,'Calcul en cours','info')
    put(122,(127-countState('skip')-countState('unknown'))+' interprétables · '+countState('unknown')+' incertains · '+countState('skip')+' non exécutés','info')
    done=true
    if(extended&&!live)showProof(results,evidence)
    current=results
    $('search').value=$('filter').value=''
    summary()
    render()
    $('status').textContent='Sur 127 contrôles · '+results[122].value
    if(live&&!base)$('status').textContent+=' · Relancez pour vérifier le témoin et comparer les deux passages.'
    if(live)$('run').textContent=base?'Relancer les mesures ↗':'Mesurer une seconde fois ↗'
    $('run').textContent='Relancer l’analyse ↗'
  }catch{
    $('status').textContent='Analyse interrompue. Aucun résultat de protection ne peut être déduit.'
  }finally{
    $('full').checked=['ice','partition','persist'].every(id=>$(id).checked)
    $('ice').disabled=$('persist').disabled=false
    for(const id of ['run','reset','import','ip','partition','full','live','dnsLive','stunLive','dnsRef'])$(id).disabled=false
  }
}
$('run').onclick=scan
$('reset').onclick=()=>{
  base=current=null
  changed.clear()
  showIP=true
  $('ip').value=$('search').value=$('filter').value=$('status').textContent=''
  $('balance').hidden=true
  $('counts').replaceChildren()
  $('findings').replaceChildren()
  $('reasons').replaceChildren()
  $('full').checked=$('ice').checked=$('persist').checked=$('partition').checked=false
  $('live').checked=false
  $('live').onchange()
  $('dnsRef').value=''
  $('dnsLive').checked=$('stunLive').checked=true
  $('labResults').replaceChildren()
  $('trace').replaceChildren()
  $('proof').hidden=true
  $('proofTitle').textContent=$('breakdown').textContent=''
  if(backend)clearWitness()
  $('delta').textContent=''
  $('filter').length=2
  $('run').textContent='Lancer l’analyse ↗'
  $('list').replaceChildren()
  render()
}
$('import').onclick=()=>$('file').click()
$('file').onchange=async()=>{
  const file=$('file').files[0]
  $('file').value=''
  if(!file)return
  try{
    if(file.size>8192)throw Error()
    const parsed=parseReport(await file.text())
    $('reset').click()
    base=parsed
    $('status').textContent='Référence importée. Lancez une analyse pour comparer les états.'
  }catch{$('status').textContent='Ce fichier n’est pas un rapport Dektès compatible.'}
}
$('save').onclick=()=>{
  const a=el('a')
  a.href=URL.createObjectURL(new Blob([JSON.stringify(reduced(current))],{type:'application/json'}))
  a.download='dektes.json'
  a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),2000)
}
render()
