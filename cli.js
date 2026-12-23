#!/usr/bin/env node
'use strict';
const fs=require('node:fs'),A=require('./audit.js');
const args=process.argv.slice(2);
if(args.includes('--help')||args.includes('-h')){
  console.log('Usage: node cli.js [file|-] [--json]\nReads CSV/TSV/TXT. Default output CSV. --json exports structured results. Exit 2 if any errors; 1 if input cannot be read.');process.exit(0);
}
try{
 const path=args.find(x=>x!=='--json')||'-';
 const text=fs.readFileSync(path==='-'?0:path,'utf8');
 const rows=A.auditWithCorrections(A.parseInput(text));
 if(!rows.length)throw Error('No URLs to audit.');
 process.stdout.write(args.includes('--json')?JSON.stringify({summary:A.summarize(rows),rows},null,2)+'\n':A.toCSV(rows)+'\n');
 process.exitCode=rows.some(r=>r.status==='error')?2:0;
}catch(e){console.error(e.message);process.exitCode=1;}
