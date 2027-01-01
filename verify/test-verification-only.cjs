'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'), crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),cp=require('node:child_process');
const verifier=require('./report-verification.cjs');
const pair=crypto.generateKeyPairSync('ed25519'),other=crypto.generateKeyPairSync('ed25519');
const nonce='1234567890abcdef1234567890abcdef';
const pin=verifier.fingerprint(pair.publicKey);
const time=Date.now();
const report={schema:'PAI-SECURITY-REPORT-V1',issuer:'PAI Security',key_id:pin,algorithm:'Ed25519',issued_at:new Date(time).toISOString(),expires_at:new Date(time+120000).toISOString(),nonce,report_id:crypto.randomUUID(),category:'priority_review',caveat:'Client signals are untrusted; no authenticity or malware verdict.'};
// Synthetic test-only signing fixture. No application signing code or persistent keys.
const signature=crypto.sign(null,Buffer.from('PAI-SECURITY-REPORT-V1\n'+JSON.stringify(report)),pair.privateKey).toString('base64url');
const envelope={report,signature};
test('public verifier synthetic fixture and pinned key policy',()=>{
 assert.equal(verifier.verifyCurrentReport(envelope,pair.publicKey,pin,{expectedNonce:nonce}),true);
 assert.equal(verifier.verifyArchivedReport(envelope,other.publicKey,pin),false);
 assert.equal(verifier.verifyArchivedReport(envelope,pair.publicKey,'f'.repeat(64)),false);
 const e=JSON.parse(JSON.stringify(envelope));e.report.category='review';
 assert.equal(verifier.verifyArchivedReport(e,pair.publicKey,pin),false);
});
test('reject duplicate/oversize/alternate encodings; compact and pretty JSON accepted',()=>{
 const good=JSON.stringify(envelope);
 assert.deepEqual(verifier.parseEnvelope(good),envelope);
 assert.deepEqual(verifier.parseEnvelope(JSON.stringify(envelope,null,2)+'\n'),envelope);
 for(const invalid of [good.replace('"signature":','"signature":"fake","signature":'), ' '.repeat(5000)+good, good.replace('"report":','"report" :'),'{bad'])
 assert.throws(()=>verifier.parseEnvelope(invalid));
});
test('CLI archival/current integrity and wrong nonce/key/fingerprint failures',()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'pai-report-cli-'));
 try{
  const report=path.join(dir,'report.json'),key=path.join(dir,'trusted.pem');
  fs.writeFileSync(report,JSON.stringify(envelope));fs.writeFileSync(key,pair.publicKey.export({type:'spki',format:'pem'}));
  const run=(...a)=>cp.spawnSync(process.execPath,[path.join(__dirname,'report-verification.cjs'),report,key,...a],{encoding:'utf8'});
  assert.equal(run(pin).status,1);assert.equal(run(pin,'--archive').status,0);assert.match(run(pin,'--archive').stdout,/archived/);
  assert.equal(run(pin,'--nonce',nonce).status,0);assert.equal(run(pin,'--nonce','a'.repeat(32)).status,1);assert.equal(run('a'.repeat(64),'--archive').status,1);
  fs.chmodSync(key,0o600);fs.writeFileSync(key,pair.privateKey.export({type:'pkcs8',format:'pem'}),{mode:0o600});assert.equal(run(pin,'--archive').status,1);
  fs.writeFileSync(key,other.publicKey.export({type:'spki',format:'pem'}));assert.equal(run(pin,'--archive').status,1);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
