import {controls} from './controls.mjs'
import {laboratory} from './lab.mjs'
import {createServer as httpsServer} from 'node:https'
import {readFileSync} from 'node:fs'
import {networkLookup,loadNetworks} from './networks.mjs'
import {fixtures} from './probes.mjs'
import {createServer} from 'node:http'
import {isIP} from 'node:net'
import {fileURLToPath} from 'node:url'
import {build} from './build.mjs'

const partitionPage=readFileSync(new URL('./public/partition.html',import.meta.url),'utf8')
export function application(origin='',networks=[],credentials=null,peer='',adapter=null){
  let lab,expires=0
  const lookup=networkLookup(networks)
  if(origin && (!origin.startsWith('https://') || new URL(origin).origin!==origin)) throw Error('PUBLIC_ORIGIN doit être une origine HTTPS sans barre finale')
  if(peer&&(!origin||!peer.startsWith('https://')||new URL(peer).origin!==peer||new URL(peer).hostname===new URL(origin).hostname))throw Error('PARTITION_ORIGIN doit être un second site HTTPS')
  const probe=fixtures()
  const page=adapter ? build(true).replace('</script>',()=> '\n;'+adapter.script+'</script>') : build(true)
  const listen=credentials?fn=>httpsServer(credentials,fn):createServer
  return listen(async(req,res)=>{
    const scheme=credentials?'https://':'http://'
    const publicURL=origin||scheme+req.headers.host
    const h=req.headers
    const host=h.host
    const allowed=origin ? host===new URL(origin).host : ['localhost','127.0.0.1'].some(n=>host===n+':'+req.socket.localPort)
    res.setHeader('Cache-Control','no-store')
    res.setHeader('Referrer-Policy','no-referrer')
    res.setHeader('X-Content-Type-Options','nosniff')
    res.setHeader('Content-Security-Policy',"frame-ancestors 'none'")
    res.setHeader('Cross-Origin-Resource-Policy','same-origin')
    const fail=status=>{res.writeHead(status);res.end()}
    if(peer&&host===new URL(peer).host&&req.method==='GET'&&req.url==='/partition'){
      res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; frame-ancestors "+origin)
      res.setHeader('Content-Type','text/html; charset=utf-8')
      return res.end(partitionPage.replace('OPPOSITE',origin))
    }
    if(!allowed)return fail(403)
    if(adapter&&req.url==='/antyx/reference')return adapter.reference(req,res,fail)
    if(probe(req,res,publicURL))return
    if(req.method!=='GET')return fail(405)
    if(req.url==='/'||req.url==='/index.html'){
      res.setHeader('Content-Type','text/html; charset=utf-8')
      if(!origin){
        const opposite=scheme+(host.startsWith('127.')?'localhost':'127.0.0.1')+':'+req.socket.localPort
        return res.end(page.replace("frame-src 'self'", "frame-src 'self' "+opposite))
      }
      const configured=page.replace('data-hosted="no"','data-hosted="yes"')
      if(peer)return res.end(configured.replace("frame-src 'self'", "frame-src 'self' "+peer).replace('data-peer=""','data-peer="'+peer+'"'))
      return res.end(configured)
    }
    if(req.url==='/partition'&&!origin){
      const opposite=scheme+(host.startsWith('127.')?'localhost':'127.0.0.1')+':'+req.socket.localPort
      res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; frame-ancestors "+opposite)
      res.setHeader('Content-Type','text/html; charset=utf-8')
      return res.end(partitionPage.replace('OPPOSITE',opposite))
    }
    if(req.url!=='/api/observe'&&req.url!=='/api/lab'&&req.url!=='/api/controls')return fail(404)
    if(h['x-dektes']!=='1'||(h.origin && h.origin!==publicURL)||
      (h['sec-fetch-site'] && h['sec-fetch-site']!=='same-origin'))return fail(403)
    if(req.url==='/api/controls'){
      if(!lab||Date.now()>expires){
        lab=laboratory().then(async samples=>({samples,proof:await controls(samples)}))
        expires=Date.now()+60000
      }
      res.setHeader('Content-Type','application/json')
      try{return res.end(JSON.stringify((await lab).proof))}catch{return fail(503)}
    }
    if(req.url==='/api/lab'){
      if(origin||!['127.0.0.1','::1'].includes(req.socket.remoteAddress))return fail(403)
      if(!lab||Date.now()>expires){
        lab=laboratory().then(async samples=>({samples,proof:await controls(samples)}))
        expires=Date.now()+15000
      }
      res.setHeader('Content-Type','application/json')
      try{return res.end(JSON.stringify((await lab).samples))}catch{return fail(503)}
    }
    // A native TLS listener never trusts reverse proxy headers.
    const address=credentials?req.socket.remoteAddress:origin && isIP(h['x-dektes-ip']) ? h['x-dektes-ip'] : null
    const conn=h['x-dektes-proto']
    const tls=credentials?req.socket.getProtocol():h['x-dektes-tls']
    const cipher=credentials?req.socket.getCipher().standardName:h['x-dektes-cipher']
    res.setHeader('Accept-CH','Sec-CH-Prefers-Color-Scheme')
    const headers={}
    for(const key of ['user-agent','accept-language','accept','accept-encoding','sec-fetch-mode','sec-fetch-site','sec-ch-ua','sec-ch-ua-platform','sec-ch-ua-mobile','sec-gpc','dnt']){
      if(h[key])headers[key]=h[key].slice(0,512)
    }
    res.setHeader('Content-Type','application/json')
    res.end(JSON.stringify({headers,localLab:!origin,tcp:!origin||!!credentials,network:lookup(address),cipher:(origin||credentials)&&/^TLS_[A-Z0-9_]{3,90}$/.test(cipher)?cipher:null,address,family:isIP(address),referrer:!!h.referer,
      proxy:!!(h.forwarded||h['x-forwarded-for']||h.via),
      protocol:origin&&!credentials ? (/^HTTP\/[123](\.\d)?$/.test(conn)?conn:null) : 'HTTP/'+req.httpVersion,
      tls:(origin||credentials) && /^(tlsv?)?1\.[23]$/i.test(tls)?tls:null}))
  })
}
if(process.argv[1]===fileURLToPath(import.meta.url)){
  const {TLS_KEY,TLS_CERT}=process.env
  if(!!TLS_KEY!==!!TLS_CERT)throw Error('Fournir TLS_KEY et TLS_CERT ensemble')
  const credentials=TLS_KEY?{key:readFileSync(TLS_KEY),cert:readFileSync(TLS_CERT)}:null
  const server=application(process.env.PUBLIC_ORIGIN,loadNetworks(process.env.NETWORKS_FILE),credentials,process.env.PARTITION_ORIGIN)
  server.listen(Number(process.env.PORT??8787),'127.0.0.1',()=>console.log('Dektès · '+(process.env.PUBLIC_ORIGIN||(credentials?'https':'http')+'://127.0.0.1:'+server.address().port)))
}
