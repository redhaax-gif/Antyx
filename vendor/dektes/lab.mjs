// Fixed loopback fixtures, never a caller-selected target.
import {createServer,connect} from 'node:net'
import {createSocket} from 'node:dgram'
import {Resolver} from 'node:dns/promises'
import {once} from 'node:events'
import {randomBytes} from 'node:crypto'
import {createServer as tlsServer,connect as tlsConnect} from 'node:tls'
import {execFile} from 'node:child_process'
import {promisify} from 'node:util'
import {mkdtemp,readFile,rm} from 'node:fs/promises'
import {tmpdir,devNull} from 'node:os'
import {join} from 'node:path'

const v4='127.0.0.1', v6='::1'
async function tcp(host,proof){
  const server=createServer(s=>{if(proof)proof.ipv4Peer=s.remoteAddress;s.end()})
  let client
  try{
    server.listen(0,host)
    await once(server,'listening')
    client=connect(server.address().port,host)
    await once(client,'connect',{signal:AbortSignal.timeout(1000)})
    return client.remoteFamily
  }finally{client?.destroy();server.close()}
}

async function dns(proof){
  const socket=createSocket('udp4')
  const resolver=new Resolver({timeout:600,tries:1})
  const seen=new Set()
  try{
    socket.bind(0,v4)
    await once(socket,'listening')
    resolver.setServers([v4+':'+socket.address().port])
    const name=Buffer.from('0664656b746573047465737400','hex')
    socket.on('message',(q,peer)=>{
      if(peer.address!==v4||q.length<29||!q.subarray(12,25).equals(name)||q.readUInt16BE(27)!==1)return
      const type=q.readUInt16BE(25)
      if(type!==1&&type!==28)return
      const addr=type===1?Buffer.from([127,0,0,1]):Buffer.from('00000000000000000000000000000001','hex')
      const head=Buffer.from('84000001000100000000','hex')
      const answer=Buffer.from([192,12,0,type,0,1,0,0,0,0,0,addr.length])
      proof.source=peer.address
      proof[type===1?'a':'aaaa']++
      seen.add(type)
      socket.send(Buffer.concat([q.subarray(0,2),head,q.subarray(12,29),answer,addr]),peer.port,v4,()=>{})
    })
    const [a,aaaa]=await Promise.all([resolver.resolve4('dektes.test'),resolver.resolve6('dektes.test')])
    proof.matches=proof.source===v4&&a[0]===v4&&aaaa[0]===v6
    return seen.size===2&&a[0]===v4&&aaaa[0]===v6
  }finally{resolver.cancel();socket.close()}
}

async function udp(){
  const receiver=createSocket('udp4'),sender=createSocket('udp4')
  try{
    for(const s of [receiver,sender]){
      s.bind(0,v4)
      await once(s,'listening')
    }
    const token=randomBytes(16)
    const received=once(receiver,'message',{signal:AbortSignal.timeout(900)})
    sender.send(token,receiver.address().port,v4)
    const [msg,peer]=await received
    return peer.address===v4&&peer.port===sender.address().port&&msg.equals(token)
  }finally{receiver.close();sender.close()}
}

async function tls(){
  const dir=await mkdtemp(join(tmpdir(),'dektes-'))
  let server,client
  try{
    await promisify(execFile)('openssl',['req','-config',devNull,'-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','1','-keyout','key.pem','-out','cert.pem','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],{cwd:dir,timeout:2200,windowsHide:true})
    const cert=await readFile(join(dir,'cert.pem'))
    server=tlsServer({key:await readFile(join(dir,'key.pem')),cert},s=>s.end())
    server.listen(0,v4)
    await once(server,'listening')
    client=tlsConnect({host:v4,port:server.address().port,servername:'localhost',ca:cert,rejectUnauthorized:true})
    await once(client,'secureConnect',{signal:AbortSignal.timeout(1200)})
    if(!client.authorized)throw Error()
    return {protocol:client.getProtocol(),cipher:client.getCipher().standardName}
  }finally{
    client?.destroy()
    server?.close()
    await rm(dir,{recursive:true,force:true})
  }
}

export async function laboratory(){
  const proof={dnsProof:{a:0,aaaa:0}}
  const entries={ipv4:tcp(v4,proof),ipv6:tcp(v6),dns:dns(proof.dnsProof),udp:udp(),tls:tls()}
  const values=await Promise.allSettled(Object.values(entries))
  return {...proof,...Object.fromEntries(Object.keys(entries).map((k,i)=>[k,values[i].status==='fulfilled'?values[i].value:null]))}
}
