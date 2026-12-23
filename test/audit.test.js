'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),A=require('../audit.js');
const base='https://example.com/?utm_source=google&utm_medium=cpc&utm_campaign=spring';
const audit=x=>A.audit(A.parseInput(x)),has=(r,c,k)=>r.issues.some(i=>i.code===c&&(!k||i.field===k));
test('clean campaign URL',()=>assert.equal(audit(base)[0].status,'pass'));
test('missing and empty required',()=>{let [r]=audit('https://example.com/?utm_source=&utm_medium=cpc');assert(has(r,'missing_required','utm_campaign'));assert(has(r,'empty_value','utm_source'));assert.equal(r.status,'error');});
test('case variants and duplicate parameters',()=>{let [r]=audit(base+'&UTM_SOURCE=google');assert(has(r,'duplicate_key','utm_source'));assert(has(r,'key_case','UTM_SOURCE'));});
test('batch case consistency',()=>{let rows=audit(base+'\n'+base.replace('google','Google'));assert(rows.every(r=>has(r,'inconsistent_value','utm_source')));});
test('spaces and encoded values preserve meaning',()=>{let [r]=audit(base.replace('spring','spring%20sale'));assert.equal(r.fields.utm_campaign,'spring sale');assert(has(r,'embedded_space'));});
test('URL fragment does not count as campaign query',()=>{let [r]=audit('https://example.com/#utm_source=x&utm_medium=cpc&utm_campaign=z');assert(has(r,'fragment_utm'));assert(has(r,'missing_required'));});
test('invalid scheme and malformed URL',()=>{for(const r of audit('javascript:alert(1)\nhttps://'))assert(has(r,'invalid_url'));});
test('malformed percent encoding',()=>assert(has(audit(base+'%GG')[0],'bad_encoding')));
test('unknown utm typo',()=>assert(has(audit(base.replace('utm_source','utm_sorce'))[0],'unknown_utm')));
test('macro is informational not invalid encoding',()=>{let [r]=audit(base.replace('spring','%%CAMPAIGN%%'));assert(has(r,'dynamic_macro'));assert(!has(r,'bad_encoding'));});
test('duplicate URLs',()=>assert(audit(base+'\n'+base).every(r=>has(r,'duplicate_url'))));
test('CSV column and quoted comma',()=>{let rs=A.parseInput('label,url\n"a,b","'+base+'"\n"c","'+base+'&utm_content=x,y"');assert.equal(rs.length,2);assert.equal(rs[1].url,base+'&utm_content=x,y');assert.equal(rs[1].line,3);});
test('CSV semicolon and TSV',()=>{for(const sep of [';','\t'])assert.equal(A.parseInput('label'+sep+'url\nmy'+sep+base)[0].url,base)});
test('one URL per line with comma and no header',()=>assert.equal(A.parseInput(base+'&utm_content=a,b')[0].url,base+'&utm_content=a,b'));
test('header and missing URL cell',()=>{const records=A.parseInput('name,url\nfoo,\nbar,'+base);assert.equal(records[0].url,'');assert(has(A.audit(records)[0],'empty_url'));});
test('privacy and credentials flagged',()=>{assert(has(audit(base+'&access_token=x')[0],'sensitive_key'));assert(has(audit(base.replace('spring','test%40example.com'))[0],'possible_email'));assert(has(audit(base.replace('example.com','user:pass@example.com'))[0],'credentials'));});
test('custom required and allowlist',()=>{let [r]=A.audit(A.parseInput(base),{required:['utm_content'],sources:['yandex']});assert(has(r,'missing_required','utm_content'));assert(has(r,'not_allowed','utm_source'));});
test('safe CSV formula escape',()=>{let r=audit(base.replace('spring','%3D1%2B1'))[0];assert(A.toCSV([r]).includes('"\'=1+1"'));});
test('summary counts partition input',()=>{let rows=audit(base+'\n'+base+'\ninvalid');let c=A.summarize(rows).counts;assert.equal(c.total,c.error+c.warning+c.info+c.pass);assert.equal(c.warning,2);assert.equal(c.error,1);});
test('no URL fetch: engine does not use fetch',()=>{let saved=global.fetch;global.fetch=()=>{throw Error('Network forbidden');};try{assert.equal(audit(base)[0].status,'pass')}finally{global.fetch=saved}});
test('reject oversized input',()=>assert.throws(()=>A.parseInput('x'.repeat(A.MAX_CHARS+1))));
test('unclosed quoted table',()=>assert.throws(()=>A.parseInput('label,url\nname,"'+base)));

const corrected=(url,options)=>A.auditWithCorrections(A.parseInput(url),options)[0];
test('proposed case of parameter key only and no unrelated encoding change',()=>{
 const url='https://example.com/a?keep=a%20b&UTM_Source=Google&utm_medium=cpc&utm_campaign=spring#section';
 const r=corrected(url); assert.equal(r.suggested_url,url.replace('UTM_Source','utm_source'));assert.equal(r.url,url);assert(r.changes.some(x=>x.code==='key_case'));assert.equal(r.remaining_status,'info');
});
test('proposal leaves template intact',()=>{
 let url='https://example.com/?utm_source=Yandex&utm_medium=cpc&utm_campaign=%%CAMPAIGN%%&UTM_Content={ad_id}#x';
 let r=corrected(url,{lowercase:true});assert.equal(r.suggested_url,url.replace('Yandex','yandex').replace('UTM_Content','utm_content'));assert(r.suggested_url.includes('%%CAMPAIGN%%'));
});
test('identical duplicate removed, conflicting duplicate left alone',()=>{
 let x=corrected(base+'&utm_source=google');assert.equal(x.suggested_url,base);assert.equal(x.remaining_status,'pass');assert(x.ready);
 let y=corrected(base+'&utm_source=other');assert.equal(y.suggested_url,base+'&utm_source=other');assert.equal(y.remaining_status,'error');assert(y.blocked.includes('conflicting_values:utm_source'));
});
test('known typo corrected only when unique and unambiguous',()=>{
 let x=corrected(base.replace('utm_source','utm_sorce'));assert.equal(x.suggested_url,base);assert(x.ready);
 let y=corrected(base+'&utm_sorce=yandex');assert.equal(y.suggested_url,base+'&utm_sorce=yandex');assert(!y.ready);
});
test('lowercase values opt in; trim preserves rest',()=>{
 let url=base.replace('google','%20Google%20');
 let a=corrected(url);assert(a.suggested_url.includes('utm_source=Google'));assert(!a.ready);
 let b=corrected(url,{lowercase:true});assert.equal(b.suggested_url,base);assert(b.ready);
});
test('explicit defaults fill missing fields without guessing',()=>{
 let url='https://example.com/?x=1&utm_source=google';
 let a=corrected(url);assert.equal(a.suggested_url,url);assert(!a.ready);
 let b=corrected(url,{defaults:{utm_medium:'cpc',utm_campaign:'new sale'}});assert(b.suggested_url.includes('utm_campaign=new%20sale'));assert.equal(b.remaining_status,'info');
 let c=corrected('https://example.com/',{defaults:{utm_source:'google',utm_medium:'cpc',utm_campaign:'spring'}});assert.equal(c.suggested_url,base);assert(c.ready);
});
test('sensitive, signed and malformed URLs are preserved',()=>{
 for(const url of [base.replace('utm_source','UTM_Source')+'&signature=x',base.replace('utm_source','UTM_Source')+'&access_token=x',base.replace('utm_source','UTM_Source')+'&x=%GG']){
  const r=corrected(url);assert.equal(r.suggested_url,url);assert(!r.ready);assert(r.blocked.length);
 }
});
test('fragment not moved into the query',()=>{
 let url='https://example.com/#utm_source=yandex&utm_medium=cpc&utm_campaign=spring';
 let r=corrected(url);assert.equal(r.suggested_url,url);assert(!r.ready);
});
test('remaining issues rechecked across suggested batch',()=>{
 const rows=A.auditWithCorrections(A.parseInput(base+'\n'+base.replace('google','Google')),{lowercase:true});
 assert.equal(rows[1].suggested_url,base);assert(rows.every(r=>r.remaining_issues.some(i=>i.code==='duplicate_url')));assert.deepEqual(A.readyURLs(rows),[]);
});
test('CSV includes suggestion, repair actions and final status',()=>{
 let rows=A.auditWithCorrections(A.parseInput(base.replace('utm_source','UTM_Source')));
 let csv=A.toCSV(rows);assert(csv.includes('"suggested_url"'));assert(csv.includes('"remaining_status"'));assert(csv.includes('key_case(utm_source)'));assert.deepEqual(A.readyURLs(rows),[base]);
});

test('ambiguous source/medium excluded from observed pairs',()=>{let rows=audit(base+'&utm_source=yandex');assert.deepEqual(A.summarize(rows).pairs,[]);});
