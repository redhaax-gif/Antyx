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
  const deadline=setTimeout(()=>complete(null),50000)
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
const live=filtered&&process.argv[3]==='ip'
const [before,after]=await Promise.all([measure(referenceDir,false),measure('/tmp/home/profile',live)])
console.log(JSON.stringify({secure,live,before,after}))
