// Runs only in the Firefox network namespace. The bridge configures both temporary profiles.
import {spawn} from 'node:child_process'
import {once} from 'node:events'
import {existsSync, readFileSync} from 'node:fs'
import {application} from './server.mjs'
import {makeCredentials} from './temporary.mjs'

const referenceDir = '/tmp/reference'
const certutil = existsSync('/usr/bin/certutil') ? '/usr/bin/certutil' : '/run/antyx/dektes/certutil'
const secure = existsSync(certutil) && existsSync('/usr/bin/openssl')
async function serve(profile, adapter) {
  const creds = secure ? makeCredentials(profile, certutil) : null
  const server = application('', [], creds, '', adapter)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return {server, url:(secure?'https':'http')+'://127.0.0.1:'+server.address().port}
}

const script=readFileSync(new URL('./compare.js',import.meta.url),'utf8')
const allowed=new Set(['visible','info','absent','blocked','skip','unknown','lab'])

async function measure(profile, live){
  let complete
  const pending=new Promise(resolve=>{complete=resolve})
  const {server,url}=await serve(profile,{
    script:'const antyxLive='+live+';\n'+script,
    reference(req,res,fail){
      if(req.method!=='POST'||req.headers.origin!==url||!(Number(req.headers['content-length'])<=280000))return fail(403)
      let data=''
      req.setEncoding('utf8')
      req.on('data',chunk=>{data+=chunk})
      req.on('end',()=>{
        try{
          const rows=JSON.parse(data)
          if(!Array.isArray(rows)||rows.length!==127||!rows.every(r=>
            Array.isArray(r)&&r.length===2&&allowed.has(r[0])&&typeof r[1]==='string'&&r[1].length<=512))return fail(400)
          res.end()
          complete(rows)
        }catch{fail(400)}
      })
    }
  })
  const child=spawn('/usr/lib/firefox/firefox',['-headless','-no-remote','-profile',profile,url],{stdio:'ignore'})
  child.once('exit',()=>complete(null))
  // Two consecutive 65 s scans per profile. Each sandbox owns its own deadline.
  const deadline=setTimeout(()=>complete(null),live ? 155000 : 50000)
  try{
    const rows=await pending
    if(!rows)throw Error('Analyse interrompue')
    return rows
  }finally{
    clearTimeout(deadline)
    server.close()
    if(child.exitCode===null)child.kill()
  }
}
const live=process.argv[2]==='network'
const phase=process.env.ANTYX_PHASE
if(phase==='before'||phase==='after'){
  const profile=phase==='before'?referenceDir:'/tmp/home/profile'
  console.log(JSON.stringify({secure,live,[phase]:await measure(profile,live)}))
}else if(phase==='both'){
  const [before,after]=await Promise.all([measure(referenceDir,live),measure('/tmp/home/profile',live)])
  console.log(JSON.stringify({secure,live,before,after}))
}else throw Error('Phase inconnue')
