// Fixed targets only. These observations describe the test machine.
import {createSocket} from 'node:dgram'
import {createServer,connect} from 'node:net'
import {once} from 'node:events'
import {randomBytes} from 'node:crypto'
import {networkLookup,loadNetworks} from './networks.mjs'
import {fileURLToPath} from 'node:url'

const local='127.0.0.1'
async function dual(){
  const servers=[createServer(s=>s.end()),createServer(s=>s.end())]
  let client
  try{
    servers[0].listen(0,local)
    await once(servers[0],'listening')
    const {port}=servers[0].address()
    servers[1].listen(port,'::1')
    await once(servers[1],'listening')
    // Supply both loopback destinations explicitly. Never resolve a public name.
    client=connect({host:'dektes.test',port,autoSelectFamily:true,lookup:(_host,options,cb)=>{
      const records=[{address:'::1',family:6},{address:local,family:4}]
      if(options.all)cb(null,records)
      else cb(null,local,4)
    }})
    await once(client,'connect',{signal:AbortSignal.timeout(1000)})
    return client.remoteFamily
  }finally{client?.destroy();for(const s of servers)s.close()}
}

// Minimal STUN Binding exchange restricted to this pair of ephemeral sockets.
async function binding(){
  const server=createSocket('udp4'),client=createSocket('udp4')
  try{
    for(const s of [server,client]){
      s.bind(0,local)
      await once(s,'listening')
    }
    const tx=randomBytes(12)
    const request=Buffer.concat([Buffer.from('000100002112a442','hex'),tx])
    const signal=AbortSignal.timeout(1200)
    const inbound=once(server,'message',{signal})
    client.send(request,server.address().port,local)
    const [msg,peer]=await inbound
    if(!msg.equals(request)||peer.address!==local||peer.port!==client.address().port)return false
    const reply=Buffer.concat([Buffer.from('0101000c2112a442','hex'),tx,Buffer.from('002000080001000000000000','hex')])
    reply.writeUInt16BE(peer.port^0x2112,26)
    peer.address.split('.').forEach((x,i)=>reply[28+i]=Number(x)^request[4+i])
    const response=once(client,'message',{signal})
    server.send(reply,peer.port,local)
    const [result,from]=await response
    if(from.port!==server.address().port||from.address!==local||!result.equals(reply))return false
    const address=[0,1,2,3].map(i=>result[28+i]^result[4+i]).join('.')
    return address===local&&(result.readUInt16BE(26)^0x2112)===client.address().port
  }finally{client.close();server.close()}
}

const reference=networkLookup(loadNetworks(fileURLToPath(new URL('./docs/networks.example.json',import.meta.url))))
export async function controls(lab){
  const [family,stun]=await Promise.all([dual().catch(()=>null),binding().catch(()=>false)])
  const sample=reference('192.0.2.9')
  const outside=reference('198.51.100.1')
  const evidence={}
  const add=(id,ok,value)=>{if(ok)evidence[id]=value}
  add(1,lab.ipv4==='IPv4','Connexion TCP IPv4 sur 127.0.0.1')
  add(2,lab.ipv6==='IPv6','Connexion TCP IPv6 sur ::1')
  add(3,family&&evidence[1]&&evidence[2],'Deux cibles locales proposées à Node, IPv6 en premier · '+family+' sélectionnée')
  add(4,lab.dnsProof?.source===local,'Requêtes du résolveur de test reçues depuis 127.0.0.1')
  add(5,lab.dnsProof?.a&&lab.dnsProof?.aaaa,'Zone dektes.test · '+lab.dnsProof?.a+' A et '+lab.dnsProof?.aaaa+' AAAA reçues')
  add(6,lab.dnsProof?.matches,'Résolveur local attendu et source observée concordants')
  add(10,stun,'STUN sur la boucle locale · adresse et port reçus identiques à ceux de la socket Node')
  add(11,lab.udp,'Datagramme de contrôle livré sur la boucle locale')
  add(26,lab.tls?.protocol,lab.tls?.protocol)
  add(27,lab.tls?.cipher,lab.tls?.cipher)
  add(31,lab.ipv4==='IPv4','Connexion TCP locale acceptée')
  add(124,lab.ipv4Peer===local,'Adresse reçue par le témoin TCP conforme à 127.0.0.1')
  if(sample&&outside===null){
    add(12,sample.asn===64496&&sample.operator==='Exemple','Exemple fictif 192.0.2.9 · AS64496 retrouvé, adresse hors plage écartée')
    add(13,sample.region==='Région de test'&&sample.zone==='Europe/Paris','Exemple fictif · zone Europe/Paris retrouvée')
    add(14,sample.type==='Exemple','Exemple fictif · catégorie de test retrouvée')
  }
  return {evidence,reference:sample}
}
