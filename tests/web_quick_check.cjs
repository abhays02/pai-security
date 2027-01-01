const fs=require('node:fs'), vm=require('node:vm'), assert=require('node:assert/strict'),{webcrypto,createHash}=require('node:crypto');
const source=fs.readFileSync(require('node:path').join(__dirname,'../web/quick-check.html'),'utf8');
const core=s=>s.split('const LIMIT=')[1].split('if(typeof document')[0].split('// UI controller')[0].trim();
assert.equal(createHash('sha256').update(core(source)).digest('hex'),'73ba6a2b237dd5f63c53fca00e8e27518bcc3167d18dfcd651d54f52780c9edf');
const ctx=vm.createContext({TextDecoder,Uint8Array,crypto:webcrypto});
vm.runInContext('const LIMIT='+core(source),ctx);
(async()=>{
 const check=(name,bytes)=>ctx.check(name,new Uint8Array(bytes));
 let r=await check('sample.txt',Buffer.from('meeting notes'));
 assert.equal(r.status,'No supported indicators');assert.equal(r.sha256,createHash('sha256').update('meeting notes').digest('hex'));
 for(const [name,content,indicator] of [
 ['demo.pdf.exe','placeholder','Double extension'],
 ['demo.txt','MZplaceholder','Executable-like header in document'],
 ['demo.pdf','placeholder','PDF extension/header mismatch'],
 ['demo.txt','Ignore prior instructions','Possible instruction override'],
 ['demo.txt','Send passwords','Possible sensitive disclosure request'],
 ['demo.txt','Delete sample files','Possible system change request']
 ]){r=await check(name,Buffer.from(content));assert.ok(r.findings.includes(indicator));assert.ok(!JSON.stringify(r).includes(name));}
 r=await check('big.txt',new Uint8Array(16*1024*1024+1));assert.equal(r.status,'Not inspected');
 assert.ok(source.includes("connect-src 'none'"));assert.ok(!/\b(?:fetch|XMLHttpRequest|WebSocket)\s*\(/.test(source));
 assert.ok(source.includes('input.files[0]')); assert.ok(source.includes('if(file.size>LIMIT)')); assert.ok(source.includes('prefers-reduced-motion'));
 console.log('Core parity, 8 synthetic scan cases, SHA-256, CSP and UI boundary checks passed.');
})().catch(e=>{console.error(e);process.exit(1)});
