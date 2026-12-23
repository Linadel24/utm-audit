/* UTM Audit — offline, deterministic audit engine. MIT licensed. */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.UTMAudit = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';
  const UTM = ['utm_source','utm_medium','utm_campaign','utm_content','utm_term','utm_id','utm_source_platform','utm_creative_format','utm_marketing_tactic','utm_referrer'];
  const DEFAULT_REQUIRED = ['utm_source','utm_medium','utm_campaign'];
  const MAX_ROWS = 5000, MAX_CHARS = 2000000;
  const LEVEL = { error: 3, warning: 2, info: 1 };
  const lower = x => x.toLowerCase(), canon = x => x.trim().toLowerCase();
  const header = s => canon(s).replace(/[\s_-]+/g,' ');
  const urlHeader = s => ['url','link','landing url','destination url','final url','ссылка','адрес','целевой url','целевая ссылка'].includes(header(s));
  const absUrl = s => /^https?:\/\//i.test(String(s).trim());
  function parseTable(text, sep) {
    const rows = []; let row = [], field = '', quoted = false, closed = false, line = 1, start = 1;
    const push = () => { row.push(field); field = ''; closed = false; };
    const finish = () => { push(); if(row.some(c=>c.trim()))rows.push({cells:row,line:start}); row=[]; start=line+1; };
    for(let i=0;i<text.length;i++) {
      const c=text[i];
      if(quoted){
        if(c==='"' && text[i+1]==='"'){ field+='"'; i++; }
        else if(c==='"'){ quoted=false;closed=true; }
        else { field+=c; if(c==='\n')line++; }
      } else if(c===sep){ push(); }
      else if(c==='\n'||c==='\r'){ if(c==='\r'&&text[i+1]==='\n')i++;finish();line++; }
      else if(c==='"' && field===''){quoted=true;}
      else if(closed && !/\s/.test(c)){throw Error('Malformed quoted CSV field at line '+line);}
      else if(!closed){field+=c;}
    }
    if(quoted)throw Error('Unclosed quoted CSV field at line '+start+'.');
    if(field || row.length || closed) finish();
    return rows;
  }
  function parseInput(input) {
    const text=String(input || '').replace(/^\uFEFF/,'');
    if(text.length > MAX_CHARS) throw Error('Input is larger than 2 million characters.');
    const lines=text.split(/\r\n|\n|\r/).map((value,index)=>({url:value.trim(),line:index+1})).filter(x=>x.url);
    if(!lines.length)return [];
    const first=lines[0].url;
    let rows = null;
    // A one-column export (URL header + lines) and plain URLs are common.
    if(urlHeader(first))rows=lines.slice(1);
    else if(!absUrl(first)){
      for(const sep of ['\t',';',',']){
        if(!first.includes(sep))continue;
        let parsed;
        try{ parsed=parseTable(text,sep); }catch(e){if(first.split(sep).some(c=>urlHeader(c.trim().replace(/^"|"$/g,'')))||/"/.test(first))throw e;continue;}
        if(!parsed.length || parsed[0].cells.length<2)continue;
        const cols=parsed[0].cells.map((c,i)=>urlHeader(c)?i:-1).filter(i=>i>=0);
        if(cols.length>1)throw Error('Multiple URL columns. Keep one named URL.');
        if(cols.length===1){const i=cols[0];rows=parsed.slice(1).map(r=>({url:(r.cells[i]||'').trim(),line:r.line}));break;}
        const count=parsed.reduce((n,r)=>Math.max(n,r.cells.length),0);
        const scores=Array.from({length:count},(_,i)=>parsed.filter(r=>absUrl(r.cells[i]||'')).length);
        const best=Math.max(...scores);
        if(best>0 && scores.filter(n=>n===best).length===1 && best>=Math.ceil(parsed.length/2)){
          const i=scores.indexOf(best);rows=parsed.map(r=>({url:(r.cells[i]||'').trim(),line:r.line}));break;
        }
      }
    }
    if(!rows)rows=lines.map(r=>({url:r.url[0]==='"'&&r.url.endsWith('"')?r.url.slice(1,-1).replace(/""/g,'"'):r.url,line:r.line}));
    if(rows.length>MAX_ROWS)throw Error('Maximum '+MAX_ROWS+' URLs per audit.');
    return rows;
  }
  function add(row,level,code,field='',detail=''){
    if(!row.issues.some(i=>i.code===code&&i.field===field&&i.detail===detail))row.issues.push({level,code,field,detail});
  }
  const macro = val => /\{[^{}]+\}|%%[^%]+%%|\[\[[^\]]+\]\]/.test(val);
  const privateKey = k => /^(email|e_mail|phone|phone_number|mobile|password|passwd|secret|token|access_token|auth_token|api_key|session_id|sessionid|authorization|otp)$/i.test(k);
  function auditOne(record,options){
    const row={line:record.line,url:String(record.url||''),fields:{},issues:[],host:'',status:'pass'};
    if(!row.url){add(row,'error','empty_url');return row;}
    if(/\s/.test(row.url))add(row,'warning','url_whitespace');
    if(!absUrl(row.url)){add(row,'error','invalid_url');return row;}
    let parsed;
    try{parsed=new URL(row.url.replace(/%%[^%]+%%/g,m=>m.replace(/%/g,'%25')));}catch{add(row,'error','invalid_url');return row;}
    if(!['http:','https:'].includes(parsed.protocol)||!parsed.hostname){add(row,'error','invalid_url');return row;}
    row.host=parsed.hostname;
    if(parsed.protocol==='http:')add(row,'warning','insecure_http');
    if(parsed.username||parsed.password)add(row,'error','credentials');
    const beforeHash=row.url.split('#',1)[0], queryAt=beforeHash.indexOf('?'), rawQuery=queryAt<0?'':beforeHash.slice(queryAt+1);
    // Inspect encoded query for malformed percent sequences. Dynamic %%macros%% are legal templates, not final links.
    const withoutMacros=rawQuery.replace(/%%[^%]+%%/g,'');
    try{decodeURIComponent(withoutMacros.replace(/\+/g,' '));}catch{add(row,'error','bad_encoding');}
    if(/(?:^|[?&])utm_[^=&]+=/i.test(parsed.hash.slice(1)))add(row,'warning','fragment_utm');
    const occurrences=new Map();
    for(const [key,val] of parsed.searchParams){
      if(privateKey(key))add(row,'error','sensitive_key',key);
      if(!/^utm_/i.test(key))continue;
      const k=lower(key);
      if(key!==k)add(row,'warning','key_case',key);
      if(!UTM.includes(k))add(row,'warning','unknown_utm',key);
      if(!occurrences.has(k))occurrences.set(k,[]);
      occurrences.get(k).push(val);
      if(!val.trim())add(row,'error','empty_value',key);
      if(val!==val.trim())add(row,'warning','value_whitespace',key);
      else if(/\s/.test(val))add(row,'info','embedded_space',key);
      if(macro(val))add(row,'info','dynamic_macro',key);
      if(/[A-Z]/.test(val)&&!macro(val))add(row,'info','value_case',key);
      if(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i.test(val))add(row,'error','possible_email',key);
    }
    for(const [k,values] of occurrences){row.fields[k]=values.join(' | ');if(values.length>1)add(row,'error','duplicate_key',k);}
    for(const key of options.required){
      if(!occurrences.has(key))add(row,'error','missing_required',key);
      else if(!occurrences.get(key).some(x=>x.trim())) add(row,'error','missing_required',key);
    }
    for(const [key,allowed] of [['utm_source',options.sources],['utm_medium',options.mediums]]){
      const values=occurrences.get(key)||[];
      if(allowed.length&&values.some(v=>v.trim()&&!macro(v)&&!allowed.includes(v)))add(row,'warning','not_allowed',key);
    }
    if(occurrences.has('utm_term')&&!occurrences.get('utm_content')?.some(v=>v.trim()))add(row,'info','metrica_term_without_content','utm_term');
    return row;
  }
  function audit(records,options={}){
    const opts={required:options.required??DEFAULT_REQUIRED,sources:options.sources??[],mediums:options.mediums??[]};
    const rows=records.map(r=>auditOne(r,opts)), seen=new Map(), families=new Map();
    for(const row of rows){
      if(row.url&&row.host){if(!seen.has(row.url))seen.set(row.url,[]);seen.get(row.url).push(row);}
      for(const key of UTM){
        const val=row.fields[key];if(!val||macro(val)||val.includes(' | '))continue;
        const group=key+'\u0000'+canon(val);
        if(!families.has(group))families.set(group,{key,variants:new Map()});
        const entry=families.get(group);
        if(!entry.variants.has(val))entry.variants.set(val,[]);
        entry.variants.get(val).push(row);
      }
    }
    for(const duplicates of seen.values())if(duplicates.length>1)for(const r of duplicates)add(r,'warning','duplicate_url','',String(duplicates.length));
    for(const entry of families.values())if(entry.variants.size>1)for(const group of entry.variants.values())for(const row of group)add(row,'warning','inconsistent_value',entry.key,String(entry.variants.size));
    for(const row of rows){
      row.issues.sort((a,b)=>LEVEL[b.level]-LEVEL[a.level]||a.code.localeCompare(b.code));
      row.status=row.issues.some(i=>i.level==='error')?'error':row.issues.some(i=>i.level==='warning')?'warning':row.issues.length?'info':'pass';
    }
    return rows;
  }
  function summarize(rows){
    const counts={total:rows.length,error:0,warning:0,info:0,pass:0},issues=new Map(),pairs=new Map();
    for(const row of rows){
      counts[row.status]++;
      for(const code of new Set(row.issues.map(i=>i.code)))issues.set(code,(issues.get(code)||0)+1);
      const s=row.fields.utm_source,m=row.fields.utm_medium;
      if(s&&m&&!row.issues.some(i=>i.code==='duplicate_key'&&['utm_source','utm_medium'].includes(i.field))){const id=JSON.stringify([s,m]);pairs.set(id,(pairs.get(id)||0)+1);}
    }
    return {counts,issues:[...issues].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0])),pairs:[...pairs].map(([key,count])=>({source:JSON.parse(key)[0],medium:JSON.parse(key)[1],count})).sort((a,b)=>b.count-a.count)};
  }

  // Only modify explicitly recognized UTM query components, leaving the rest byte-for-byte unchanged.
  const TYPO = Object.freeze({utm_sorce:'utm_source',utm_souce:'utm_source',utm_meduim:'utm_medium',utm_medum:'utm_medium',utm_campaing:'utm_campaign',utm_campain:'utm_campaign',utm_contnet:'utm_content',utm_conent:'utm_content',utm_trem:'utm_term'});
  const signedKey = k => /^(sig|signature|hmac|hash|expires|x-amz-.+|x-goog-.+|policy|key-pair-id)$/i.test(k);
  const decRaw = s => decodeURIComponent(s.replace(/%%[^%]+%%/g,m=>m.replace(/%/g,'%25')).replace(/\+/g,' '));
  function propose(row, opts={}){
    const original=row.url, changes=[], blocked=[];
    const block=code=>({url:original,changes:[],blocked:[code]});
    if(row.issues.some(i=>['invalid_url','empty_url','bad_encoding'].includes(i.code)))return block('invalid_input');
    if(row.issues.some(i=>['credentials','sensitive_key','possible_email'].includes(i.code)))return block('sensitive_input');
    const hashAt=original.indexOf('#'), fragment=hashAt<0?'':original.slice(hashAt), before=hashAt<0?original:original.slice(0,hashAt);
    const qAt=before.indexOf('?'), base=qAt<0?before:before.slice(0,qAt), query=qAt<0?'':before.slice(qAt+1);
    const pieces=query?query.split('&').map(raw=>{
      const i=raw.indexOf('='), rawKey=i<0?raw:raw.slice(0,i),rawVal=i<0?'':raw.slice(i+1);
      return {raw,rawKey,rawVal,key:decRaw(rawKey),val:decRaw(rawVal),drop:false,changed:false};
    }):[];
    if(pieces.some(p=>signedKey(p.key)||privateKey(p.key)))return block('signed_or_sensitive');
    const canonicalGroups=new Map(), typoGroups=new Map();
    for(const p of pieces){
      const k=lower(p.key);
      if(UTM.includes(k)){if(!canonicalGroups.has(k))canonicalGroups.set(k,[]);canonicalGroups.get(k).push(p);}
      else if(opts.fixTypos!==false&&Object.hasOwn(TYPO,k)){const dest=TYPO[k];if(!typoGroups.has(dest))typoGroups.set(dest,[]);typoGroups.get(dest).push(p);}
    }
    const change=(code,field,detail='')=>changes.push({code,field,detail});
    for(const [target, group] of typoGroups){
      if(canonicalGroups.has(target)||group.length!==1){blocked.push('ambiguous_typo:'+target);continue;}
      let p=group[0];change('rename_typo',target,p.key);p.key=target;p.rawKey=target;p.changed=true;canonicalGroups.set(target,[p]);
    }
    for(const [key,group] of canonicalGroups){
      // Different values are never merged, including empty versus nonempty.
      if(group.length>1&&new Set(group.map(p=>p.val)).size!==1){blocked.push('conflicting_values:'+key);continue;}
      const p=group[0];
      if(group.length>1){for(const duplicate of group.slice(1))duplicate.drop=true;change('remove_duplicate',key,String(group.length-1));}
      if(p.key!==key){change('key_case',key,p.key);p.key=key;p.rawKey=key;p.changed=true;}
      // Preserve template strings including macro delimiters and capitalization.
      if(!macro(p.val)){
        let next=p.val.trim();
        if(next!==p.val)change('trim_value',key);
        if(opts.lowercase===true&&['utm_source','utm_medium','utm_campaign'].includes(key)&&next!==next.toLowerCase()){
          next=next.toLowerCase();change('lowercase_value',key);
        }
        if(!next&&typeof opts.defaults?.[key]==='string'&&opts.defaults[key].trim()){
          next=opts.defaults[key].trim();change('fill_default',key);
        }
        if(next!==p.val){p.val=next;p.rawVal=encodeURIComponent(next);p.changed=true;}
      }
    }
    for(const key of DEFAULT_REQUIRED){
      const value=typeof opts.defaults?.[key]==='string'?opts.defaults[key].trim():'';
      if(value&&!canonicalGroups.has(key)&&!typoGroups.has(key)){
        // Explicit defaults are only used where the analyst provided the value.
        pieces.push({rawKey:key,rawVal:encodeURIComponent(value),key,val:value,drop:false,changed:true});change('fill_default',key);
      }
    }
    if(!changes.length)return {url:original,changes,blocked};
    const output=pieces.filter(p=>!p.drop).map(p=>p.changed?p.rawKey+'='+p.rawVal:p.raw).join('&');
    return {url:base+(output?'?'+output:(qAt>=0?'?':''))+fragment,changes,blocked};
  }
  function auditWithCorrections(records,options={}){
    const original=audit(records,options);
    const fixes=original.map(row=>propose(row,options));
    const repeated=audit(fixes.map((f,i)=>({url:f.url,line:original[i].line})),options);
    return original.map((row,i)=>{
      const fix=fixes[i],checked=repeated[i];
      return {...row,suggested_url:fix.url,changes:fix.changes,blocked:fix.blocked,
        remaining_status:checked.status,remaining_issues:checked.issues,
        ready:checked.status==='pass'&&!fix.blocked.length};
    });
  }
  function readyURLs(rows){return rows.filter(r=>r.ready).map(r=>r.suggested_url);}
  function issuesCSV(issues){return (issues||[]).map(i=>i.level+':'+i.code+(i.field?'('+i.field+')':'')+(i.detail?'['+i.detail+']':'')).join('; ');}
  function changesCSV(changes){return (changes||[]).map(i=>i.code+'('+i.field+')'+(i.detail?'['+i.detail+']':'')).join('; ');}
  function csvCell(x){const value=String(x??'');return '"'+(/^[\s\uFEFF\u0000-\u001F]*[=+@-]/.test(value)||/^[\t\r\n]/.test(value)?"'":'')+value.replace(/"/g,'""')+'"';}
  function toCSV(rows){const header=['row','status','url','host',...UTM,'issues','suggested_url','changes','remaining_status','remaining_issues','manual_review','ready'];return [header,...rows.map(r=>[r.line,r.status,r.url,r.host,...UTM.map(k=>r.fields[k]||''),issuesCSV(r.issues),r.suggested_url??r.url,changesCSV(r.changes),r.remaining_status??r.status,issuesCSV(r.remaining_issues??r.issues),(r.blocked||[]).join('; '),r.ready===true?'yes':r.ready===false?'no':''])].map(r=>r.map(csvCell).join(',')).join('\r\n');}
  return {UTM,DEFAULT_REQUIRED,MAX_ROWS,MAX_CHARS,parseInput,audit,auditWithCorrections,readyURLs,summarize,toCSV};
});
