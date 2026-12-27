import {readFileSync, mkdirSync, writeFileSync} from 'node:fs'
import {fileURLToPath} from 'node:url'
const read = path => readFileSync(new URL(path,import.meta.url),'utf8')
let group
export const rows=[]
for(const line of read('docs/observations.txt').trim().split(/\r?\n/)){
  if(line.startsWith('@')){group=line.slice(1);continue}
  const [sources,mode,priority,name,note]=line.split('|')
  if(!note || !group) throw Error(line)
  rows.push({id:rows.length+1,group,mode,priority,name,note})
}
export function build(server=false){
  const js=['browser','media','checks',...(server?['probes','languages','internet']:[]),'app'].map(name=>read('public/'+name+'.js')).join('\n;\n')
  let template=read('public/index.html')
  if(!server)template=template.replace(/(<section id="internet" hidden>[\s\S]*?<small>)[^<]+/,'$1Mode hors ligne.')
  return (server?template.replace("connect-src 'self'","frame-src 'self'; connect-src 'self' https://api.ipify.org https://api6.ipify.org https://api64.ipify.org https://api.ipquery.io https://api.ipapi.is https://*.test.dnscheck.tools wss://ws.dnscheck.tools"):template.replace("connect-src 'self'","connect-src 'none'")).replace('/*STYLE*/',()=>read('public/style.css'))
    .replace('/*APP*/',()=> 'const catalogue='+JSON.stringify(rows)+', backend='+server+';\n'+js)
}
if(process.argv[1]===fileURLToPath(import.meta.url)){
  mkdirSync('dist',{recursive:true})
  writeFileSync('dist/index.html',build())
}
