// Fixed fixtures. No request bodies, addresses or browser data are stored.
export function fixtures(){
  const receipts=new Map()
  return function(req,res,origin){
    const path=req.url
    const h=req.headers
    const finish=(status,body='',type='text/plain')=>{
      res.writeHead(status,{'Content-Type':type})
      res.end(body)
      return true
    }
    const match=/^\/probe\/(send|receipt)\/([a-f0-9]{32})$/.exec(path)
    if(match){
      if(h['sec-fetch-site']!=='same-origin')return finish(403)
      const id=match[2]
      if(match[1]==='send'){
        if(req.method!=='POST'||(h.origin!==origin&&h.origin!=='null')||h['content-length']!=='0'||h['transfer-encoding'])return finish(403)
        if(receipts.get(id)!==false)return finish(403)
        receipts.set(id,true)
        return finish(204)
      }
      if(req.method!=='GET'||h['x-dektes']!=='1')return finish(403)
      if(!receipts.has(id)){
        if(receipts.size>=1024)return finish(429)
        receipts.set(id,false)
        setTimeout(()=>receipts.delete(id),8000).unref()
      }
      return finish(receipts.get(id)?204:404)
    }
    if(req.method!=='GET')return false
    if(path==='/probe/css'){
      res.setHeader('Content-Security-Policy',"default-src 'none'; style-src 'self'; frame-ancestors 'self'; sandbox allow-same-origin")
      return finish(200,'<!doctype html><link rel="stylesheet" href="/probe/check.css"><title>CSS</title>','text/html')
    }
    if(path==='/probe/check.css')return finish(200,':root{--loaded:yes}@media (prefers-color-scheme:dark){:root{--dark:yes}}','text/css')
    if(path==='/probe/control.js'||path==='/ads/advertisement.js')return finish(200,'/* Dektès */','application/javascript')
    if(path==='/probe/hints'){
      if(h['x-dektes']!=='1')return finish(403)
      return finish(200,JSON.stringify({color:!!h['sec-ch-prefers-color-scheme']}),'application/json')
    }
    return false
  }
}
