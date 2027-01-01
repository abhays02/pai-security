const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const source=fs.readFileSync(require('node:path').join(__dirname,'../web/quick-check.html'),'utf8');
const section=source.split('// IMAGE PROVENANCE START')[1]?.split('// IMAGE PROVENANCE END')[0];
assert(section,'Image metadata analyzer is required');
const ctx=vm.createContext({Uint8Array,TextDecoder,TextEncoder});
vm.runInContext(section,ctx);
const scan=(name,bytes)=>ctx.inspectImageMetadata(name,new Uint8Array(bytes));
const PNG=Buffer.from([137,80,78,71,13,10,26,10]);
function chunk(type,data){let s=Buffer.alloc(12);s.writeUInt32BE(data.length);s.write(type,4);return Buffer.concat([s.subarray(0,8),data,s.subarray(8)])}
function png(...chunks){return Buffer.concat([PNG,...chunks,chunk('IEND',Buffer.alloc(0))])}
function text(key,value){return chunk('tEXt',Buffer.from(key+'\0'+value))}
function itext(key,value,compressed=0){return chunk('iTXt',Buffer.concat([Buffer.from(key+'\0'),Buffer.from([compressed,compressed?0:0,0,0]),Buffer.from(value)]))}
function app(marker,data){const h=Buffer.alloc(4);h[0]=255;h[1]=marker;h.writeUInt16BE(data.length+2,2);return Buffer.concat([h,data])}
function jpeg(...segments){return Buffer.concat([Buffer.from([255,216]),...segments,Buffer.from([255,217])])}
const XML='<rdf:Description Iptc4xmpExt:DigitalSourceType="http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia" xmp:CreatorTool="Adobe Photoshop 25.0" />';
const XMP=Buffer.from('http://ns.adobe.com/xap/1.0/\0'+XML);
function codes(r){return Array.from(r.indicators, x=>x.code)}
let r=scan('synthetic.png',png(text('DigitalSourceType','trainedAlgorithmicMedia')));
assert.deepEqual(codes(r),['ai_origin_declaration']);assert.equal(r.status,'indicators_found');
r=scan('synthetic.png',png(text('Software','Adobe Photoshop 25.0')));
assert.deepEqual(codes(r),['editing_software_metadata']);
r=scan('private-name.png',png(itext('XML:com.adobe.xmp',XML),text('Comment','PRIVATE_PLACEHOLDER')));
assert.deepEqual(codes(r),['ai_origin_declaration','editing_software_metadata']);assert(!JSON.stringify(r).includes('PRIVATE_PLACEHOLDER'));assert(!JSON.stringify(r).includes('private-name'));
r=scan('synthetic.jpg',jpeg(app(225,XMP)));assert.deepEqual(codes(r),['ai_origin_declaration','editing_software_metadata']);
r=scan('ai-generated.png',png(text('Comment','AI generated in Photoshop')));assert.deepEqual(codes(r),[]);assert.equal(r.status,'no_supported_metadata_indicators');
r=scan('synthetic.png',png(itext('XML:com.adobe.xmp',XML,1)));assert.deepEqual(codes(r),[]);assert.match(r.coverage,/compressed/i);
r=scan('synthetic.png',png(chunk('caBX',Buffer.from('placeholder'))));assert.deepEqual(codes(r),['unverified_provenance_marker']);
r=scan('broken.png',Buffer.concat([PNG,Buffer.from([0,0,255,255,116,69,88,116]) ]));assert.equal(r.status,'metadata_scan_incomplete');
r=scan('image.jpg',jpeg(app(225,Buffer.from('EXIF\0\0Adobe Photoshop'))));assert.deepEqual(codes(r),[]); // no EXIF inference
r=scan('image.png',png(text('Software','x'.repeat(70000))));assert.match(r.coverage,/limit/i);assert.deepEqual(codes(r),[]);
r=scan('bad.jpg',Buffer.from([1,2,3]));assert.equal(r.status,'not_inspected');
assert.equal(scan('plain.txt',Buffer.from('hello')),null);
assert.equal(scan('huge.png',new Uint8Array(16*1024*1024+1)).status,'not_inspected');
r=scan('unknown.jpg',jpeg(app(225,Buffer.from('http://ns.adobe.com/xap/1.0/\0<rdf:Description/>'))));assert.deepEqual(codes(r),[]);assert.match(r.coverage,/generic XMP/);
r=scan('composite.png',png(text('DigitalSourceType','compositeWithTrainedAlgorithmicMedia')));assert.deepEqual(codes(r),['ai_edit_declaration']);
r=scan('algorithmic.png',png(text('DigitalSourceType','algorithmicMedia')));assert.deepEqual(codes(r),[]);
r=scan('truncated.png',Buffer.concat([PNG,text('Software','GIMP')]));assert.equal(r.status,'metadata_scan_incomplete');
r=scan('comment.jpg',jpeg(app(225,Buffer.from('http://ns.adobe.com/xap/1.0/\0<!-- '+XML+' -->'))));assert.deepEqual(codes(r),[]);
r=scan('quoted.jpg',jpeg(app(225,Buffer.from("http://ns.adobe.com/xap/1.0/\0<rdf:Description xmp:Note='Iptc4xmpExt:DigitalSourceType=\"trainedAlgorithmicMedia\"'/>"))));assert.deepEqual(codes(r),[]);
r=scan('marker.jpg',jpeg(app(235,Buffer.from('JP'))));assert.deepEqual(codes(r),[]);assert.match(r.coverage,/not interpreted/);
for(const ext of ['webp','gif','heic']){r=scan('fixture.'+ext,Buffer.from('unsupported'));assert.equal(r.status,'not_inspected');assert.deepEqual(codes(r),[]);assert.match(r.coverage,/origin unknown/);}
console.log('23 image metadata fixtures passed: PNG/JPEG source and editor declarations, provenance marker, raw metadata/filename exclusion, no inference from names or comments, compressed/oversized/malformed limits, unsupported EXIF and file cap.');
