'use strict';
// Offline public verification only; no signing, private key loading, network or file metadata.
const crypto=require('node:crypto');
const fs=require('node:fs');
const path=require('node:path');
const SCHEMA='PAI-SECURITY-REPORT-V1';
const ISSUER='PAI Security';
const ALGORITHM='Ed25519';
const CAVEAT='Client signals are untrusted; no authenticity or malware verdict.';
const CATEGORIES=new Set(['priority_review','review','no_supported_indicators','insufficient_signal']);
const FIELDS=['schema','issuer','key_id','algorithm','issued_at','expires_at','nonce','report_id','category','caveat'];
const MAX_KEY_BYTES=16384, MAX_REPORT_BYTES=4096, TTL_MS=120000;
const validNonce=value=>typeof value==='string'&&/^[a-f0-9]{32}$/.test(value);
function exactObject(obj,fields){
 if(!obj||typeof obj!=='object'||(Object.getPrototypeOf(obj)!==Object.prototype&&Object.getPrototypeOf(obj)!==null))return false;
 const keys=Reflect.ownKeys(obj);
 return keys.length===fields.length&&fields.every(k=>keys.includes(k)&&Object.hasOwn(Object.getOwnPropertyDescriptor(obj,k),'value'));
}
function assertKey(key,type){
 if(!(key instanceof crypto.KeyObject)||key.type!==type||key.asymmetricKeyType!=='ed25519')throw Error('Expected Ed25519 '+type+' key.');
}
function fingerprint(publicKey){
 assertKey(publicKey,'public');
 return crypto.createHash('sha256').update(publicKey.export({type:'spki',format:'der'})).digest('hex');
}
function validTime(value){
 if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value))return false;
 const d=new Date(value);return Number.isFinite(d.getTime())&&d.toISOString()===value;
}
function validReport(r){
 return exactObject(r,FIELDS)&&r.schema===SCHEMA&&r.issuer===ISSUER&&r.algorithm===ALGORITHM&&
 typeof r.key_id==='string'&&/^[a-f0-9]{64}$/.test(r.key_id)&&validTime(r.issued_at)&&validTime(r.expires_at)&&Date.parse(r.expires_at)-Date.parse(r.issued_at)===TTL_MS&&validNonce(r.nonce)&&
 typeof r.report_id==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(r.report_id)&&
 CATEGORIES.has(r.category)&&r.caveat===CAVEAT;
}
function canonicalBytes(report){
 if(!validReport(report))throw Error('Invalid report schema.');
 const ordered=Object.fromEntries(FIELDS.map(k=>[k,report[k]]));
 return Buffer.from(SCHEMA+'\n'+JSON.stringify(ordered),'utf8');
}
function verifyReport(envelope,trustedPublicKey,expectedFingerprint,session){
 try{
  if(!exactObject(envelope,['report','signature'])||!validReport(envelope.report))return false;
  const keyId=fingerprint(trustedPublicKey);
  if(envelope.report.key_id!==keyId||expectedFingerprint!==undefined&&expectedFingerprint!==keyId)return false;
  if(session!==undefined){
   if(!session||typeof session!=='object'||!Reflect.ownKeys(session).every(k=>['expectedNonce','now','maxAgeMs'].includes(k))||
     !validNonce(session.expectedNonce)||envelope.report.nonce!==session.expectedNonce)return false;
   const now=session.now===undefined?Date.now():session.now, maxAgeMs=session.maxAgeMs===undefined?TTL_MS:session.maxAgeMs;
   const issued=Date.parse(envelope.report.issued_at), expires=Date.parse(envelope.report.expires_at);
   if(!Number.isSafeInteger(now)||!Number.isSafeInteger(maxAgeMs)||maxAgeMs<1||maxAgeMs>TTL_MS||now<issued||now>=expires||now-issued>maxAgeMs)return false;
  }
  const sig=envelope.signature;
  if(typeof sig!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(sig))return false;
  const bytes=Buffer.from(sig,'base64url');
  if(bytes.length!==64||bytes.toString('base64url')!==sig)return false;
  return crypto.verify(null,canonicalBytes(envelope.report),trustedPublicKey,bytes);
 }catch{return false;}
}
function parseEnvelope(input){
 if(typeof input!=='string'||Buffer.byteLength(input,'utf8')>MAX_REPORT_BYTES)throw Error('Report exceeds limit.');
 const parsed=JSON.parse(input);
 // Strict compact or two-space JSON representation; rejects duplicate keys,
 // ambiguous alternate encodings, BOM and unexpected whitespace on the wire.
 const trimmed=input.trim();
 if(trimmed!==JSON.stringify(parsed)&&trimmed!==JSON.stringify(parsed,null,2))throw Error('Noncanonical JSON envelope.');
 return parsed;
}

function readPublicFile(filename,max){
 const resolved=path.resolve(filename),before=fs.lstatSync(resolved,{bigint:true});
 if(!before.isFile()||before.size<1||before.size>BigInt(max)||before.isSymbolicLink())throw Error('Invalid file.');
 const fd=fs.openSync(resolved,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0)|(fs.constants.O_NONBLOCK||0));
 try{
  const st=fs.fstatSync(fd,{bigint:true});
  if(!st.isFile()||st.dev!==before.dev||st.ino!==before.ino||st.size>BigInt(max))throw Error('Invalid file.');
  const buf=Buffer.alloc(max+1);let n=0;
  while(n<buf.length){const count=fs.readSync(fd,buf,n,buf.length-n,null);if(count===0)break;n+=count;}
  const post=fs.fstatSync(fd,{bigint:true});
  if(n>max||BigInt(n)!==st.size||post.size!==st.size||post.mtimeNs!==st.mtimeNs||post.ctimeNs!==st.ctimeNs)throw Error('Invalid file.');
  return buf.subarray(0,n);
 }finally{fs.closeSync(fd);}
}
function validPin(pin){return typeof pin==='string'&&/^[a-f0-9]{64}$/.test(pin);}
function verifyArchivedReport(envelope,trustedKey,pin){
 return validPin(pin)&&verifyReport(envelope,trustedKey,pin);
}
function verifyCurrentReport(envelope,trustedKey,pin,session){
 return validPin(pin)&&session!==undefined&&verifyReport(envelope,trustedKey,pin,session);
}
function main(args){
 try{
  const [reportFile,keyFile,pin,mode,expectedNonce]=args;
  if(!(args.length===4&&mode==='--archive'||args.length===5&&mode==='--nonce')||!validPin(pin))throw Error('Usage');
  const envelope=parseEnvelope(new TextDecoder('utf-8',{fatal:true}).decode(readPublicFile(reportFile,MAX_REPORT_BYTES)));
  const pem=readPublicFile(keyFile,MAX_KEY_BYTES);
  if(!/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\r?\n?$/.test(pem.toString('ascii')))throw Error('Expected public SPKI key PEM.');
  const key=crypto.createPublicKey(pem);
  if(!(mode==='--archive'?verifyArchivedReport(envelope,key,pin):verifyCurrentReport(envelope,key,pin,{expectedNonce})))throw Error('Verification failed.');
  console.log(mode==='--nonce'?'Valid signature and current nonce/time window; client signals remain untrusted.':'Valid archived signature; freshness and request correlation not established.');
  return 0;
 }catch{console.error('Report verification failed. Usage: node report-verification.cjs <report.json> <trusted-public-key.pem> <trusted-sha256-fingerprint> (--archive | --nonce <expected-nonce>)');return 1;}
}
if(require.main===module)process.exitCode=main(process.argv.slice(2));
module.exports={verifyArchivedReport,verifyCurrentReport,fingerprint,parseEnvelope,main};
