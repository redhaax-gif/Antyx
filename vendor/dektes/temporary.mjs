import {execFileSync} from 'node:child_process'
import {readFileSync,writeFileSync,rmSync} from 'node:fs'
import {join} from 'node:path'

export function makeCredentials(dir,certutil){
  const openssl=args=>execFileSync('openssl',args,{cwd:dir,env:{...process.env,OPENSSL_CONF:'/dev/null'},stdio:'pipe'})
  const req=['req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes']
  openssl([...req,'-x509','-days','1','-keyout','ca.key','-out','ca.pem','-subj','/CN=Dektes ephemeral test','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign'])
  openssl([...req,'-keyout','key.pem','-out','server.csr','-subj','/CN=localhost'])
  writeFileSync(join(dir,'ext.cnf'),'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
  openssl(['x509','-req','-in','server.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-days','1','-extfile','ext.cnf','-out','cert.pem'])
  rmSync(join(dir,'ca.key'))
  execFileSync(certutil,['-N','-d','sql:'+dir,'--empty-password'])
  execFileSync(certutil,['-A','-d','sql:'+dir,'-n','Dektès local temporaire','-t','C,,','-i',join(dir,'ca.pem')])
  const cert=readFileSync(join(dir,'cert.pem'))
  const key=readFileSync(join(dir,'key.pem'))
  rmSync(join(dir,'key.pem'))
  return {cert,key}
}
