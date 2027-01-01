const fs = require("node:fs"), vm = require("node:vm"), assert = require("node:assert/strict");
const {webcrypto,createHash} = require("node:crypto");
const source = fs.readFileSync(require("node:path").join(__dirname,"../web/quick-check.html"),"utf8");
const script = source.split("<script>")[1].split("</script>")[0];
function harness(crypto) {
 const els = {}, captures=[];
 const element = id => els[id] ??= {files:[],dataset:{},textContent:"",disabled:true,hidden:true,
  listeners:{}, addEventListener(type,fn){this.listeners[type]=fn}, click(){return this.listeners.click?.()}, focus(){}};
 const scope={crypto,TextDecoder,Uint8Array,Blob,document:{getElementById:element,createElement(){return {click(){}}}},
  URL:{createObjectURL(blob){captures.push(blob);return "blob:test"},revokeObjectURL(){}},
  matchMedia(){return {matches:true,addEventListener(){}}},setTimeout(){return 1},clearTimeout(){}};
 vm.createContext(scope); vm.runInContext(script,scope);
 const select = (name, size, read) => {element("file").files=[{name,size,arrayBuffer:read}]; element("file").listeners.change()};
 const data = Buffer.from("synthetic meeting notes");
 return {select,element, captures,data,scan:()=>element("run").click(),result:()=>JSON.parse(element("result").textContent)};
}
(async()=>{
 let h=harness(undefined);
 h.select("secret-name.txt",h.data.length,async()=>h.data);
 await h.scan(); let r=h.result();assert.equal(r.sha256,null);assert.match(r.notice,/Hash may be unavailable/);
 h=harness({subtle:{digest:async()=>{throw Error("unavailable")}}});
 h.select("secret-name.txt",h.data.length,async()=>h.data);
 await h.scan(); assert.equal(h.result().sha256,null);
 h=harness(webcrypto); let read=false;
 h.select("large.txt",16777217,async()=>{read=true;throw Error("should never read")});
 await h.scan();assert.equal(h.result().status,"Not inspected");assert.equal(read,false);
 h.select("error.txt",1,async()=>{throw Error("fixture read failure")});await h.scan();assert.equal(h.result().status,"Not inspected");
 let resolve;h.select("old.txt",1,()=>new Promise(r=>{resolve=r}));const old=h.scan();
 let newReads=0;
 h.select("new.txt",h.data.length,async()=>{newReads++;return h.data});
 assert.equal(h.element("download").disabled,true);
 assert.equal(h.element("run").disabled,true);
 await h.scan();assert.equal(newReads,0); // even forced listener cannot overlap a pending read
 resolve(Buffer.from("a"));await old;assert.equal(h.element("run").disabled,false);
 assert.equal(h.element("download").disabled,true);assert.match(h.element("result").textContent,/Ready/);
 await h.scan();const fresh=h.result();assert.equal(newReads,1);
 assert.equal(fresh.sha256,createHash("sha256").update(h.data).digest("hex"));
 let reject;h.select("old-fail.txt",1,()=>new Promise((r,j)=>{reject=j}));const failed=h.scan();
 h.select("new2.txt",h.data.length,async()=>h.data);
 assert.equal(h.element("run").disabled,true);reject(Error("fixture read failure"));await failed;
 assert.equal(h.element("run").disabled,false);assert.equal(h.element("download").disabled,true);
 await h.scan();const fresh2=h.result();
 // Pending hash also serializes the selected-file lifecycle.
 let finishHash,startHash;const hashing=new Promise(r=>{startHash=r});
 const stalled=harness({subtle:{digest:()=>new Promise(r=>{finishHash=r;startHash()})}});
 stalled.select("one.txt",1,async()=>Buffer.from("a"));const first=stalled.scan();
 await hashing;assert.equal(typeof finishHash,"function");
 stalled.select("two.txt",1,async()=>{throw Error("must not read while hashing")});
 assert.equal(stalled.element("run").disabled,true);await stalled.scan();
 finishHash(new Uint8Array(32));await first;assert.equal(stalled.element("run").disabled,false);
 assert.equal(stalled.element("download").disabled,true);
 h.element("download").click();let report=JSON.parse(await h.captures.at(-1).text());assert.deepEqual(report,fresh2);
 assert.ok(!JSON.stringify(report).includes("new2.txt"));assert.ok(!JSON.stringify(report).includes("synthetic meeting notes"));
 assert.match(source,/SHA-256 fingerprint can identify the file/i);
 // Use the actual file selection/controller path and verify the image report.
 h=harness(webcrypto);
 const pngsig=Buffer.from([137,80,78,71,13,10,26,10]);
 const text=Buffer.from("DigitalSourceType\0trainedAlgorithmicMedia"),len=Buffer.alloc(4),crc=Buffer.alloc(4);
 len.writeUInt32BE(text.length);const png=Buffer.concat([pngsig,len,Buffer.from("tEXt"),text,crc,Buffer.alloc(4),Buffer.from("IEND"),crc]);
 h.select("fixture.png",png.length,async()=>png);await h.scan();
 const image=h.result();assert.equal(image.image_provenance.status,"indicators_found");
 assert.equal(image.image_provenance.indicators[0].code,"ai_origin_declaration");
 assert.equal(h.element("summary").textContent,"Review image metadata");
 h.element("download").click();const imageReport=JSON.parse(await h.captures.at(-1).text());
 assert.equal(imageReport.image_provenance.indicators[0].code,"ai_origin_declaration");
 assert.ok(!JSON.stringify(imageReport).includes("fixture.png"));
 console.log("10 controller regressions passed: unavailable crypto, rejected digest, size cap, read failure, serialized stale read and failure, serialized pending hash, redacted export, fingerprint warning, image report integration");
})().catch(e=>{console.error(e);process.exit(1)});
