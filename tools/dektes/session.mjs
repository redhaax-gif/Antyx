// Runs only in the Firefox network namespace. The reference has no proxy.
import {spawn} from 'node:child_process'
import {once} from 'node:events'
import {existsSync, mkdirSync, readFileSync, writeFileSync} from 'node:fs'
import {application} from './server.mjs'
import {makeCredentials} from './temporary.mjs'

const filtered = process.argv[2] === 'filtered'
const referenceDir = '/tmp/reference'
mkdirSync(referenceDir, {mode:0o700})
writeFileSync(referenceDir+'/user.js', [
  'user_pref("network.proxy.type", 0);',
  'user_pref("browser.aboutwelcome.enabled", false);',
  'user_pref("datareporting.healthreport.uploadEnabled", false);',
].join('\n'))

const certutil = existsSync('/usr/bin/certutil') ? '/usr/bin/certutil' : '/run/antyx/dektes/certutil'
const secure = existsSync(certutil) && existsSync('/usr/bin/openssl')
async function serve(profile, adapter) {
  const creds = secure ? makeCredentials(profile, certutil) : null
  const server = application('', [], creds, '', adapter)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return {server, url:(secure?'https':'http')+'://127.0.0.1:'+server.address().port}
}

let complete
const pending = new Promise(resolve=>{complete=resolve})
const allowed = new Set(['visible','info','absent','blocked','skip','unknown'])
const first = await serve(referenceDir, {
  script: `(async()=>{
    $('full').click()
    await scan()
    if(current)await fetch('/antyx/reference',{method:'POST',body:JSON.stringify(reduced(current))})
  })()`,
  reference(req,res,fail) {
    if(req.method!=='POST'||req.headers.origin!==first.url||!(Number(req.headers['content-length'])<=2048))return fail(403)
    let data=''
    req.on('data',chunk=>{data+=chunk})
    req.on('end',()=>{
      try{
        const {version,states}=JSON.parse(data)
        if(version!==1||!Array.isArray(states)||states.length!==127||!states.every(s=>allowed.has(s)))return fail(400)
        res.end()
        complete(JSON.stringify({version,states}))
      }catch{fail(400)}
    })
  }
})
const reference=spawn('/usr/lib/firefox/firefox',['-headless','-no-remote','-profile',referenceDir,first.url],{stdio:'ignore'})
reference.once('exit',()=>complete(null))
const deadline=setTimeout(()=>complete(null),30000)
pending.then(()=>{
  clearTimeout(deadline)
  first.server.close()
  if(reference.exitCode===null)reference.kill()
})
const script=readFileSync(new URL('./compare.js',import.meta.url),'utf8')
const second=await serve('/tmp/home/profile',{
  script:'const antyxFiltered='+filtered+';\n'+script,
  reference(req,res,fail){
    if(req.method!=='GET'||req.headers['sec-fetch-site']!=='same-origin')return fail(403)
    pending.then(data=>{
      if(!data)return fail(503)
      res.setHeader('Content-Type','application/json')
      res.end(data)
    })
  }
})
console.log(second.url)
