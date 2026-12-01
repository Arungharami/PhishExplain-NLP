const categories=new Set(['url','urgency','credential']);
export function spans(text, value){
  const items=typeof value==='string'?JSON.parse(value):value;
  if(!Array.isArray(items))throw Error('Missing span array.');
  const chars=Array.from(text), keys=new Set();
  for(const s of items){
    if(!s||!categories.has(s.category)||!Number.isInteger(s.start)||!Number.isInteger(s.end)||s.start<0||s.end<=s.start||s.end>chars.length||chars.slice(s.start,s.end).join('')!==s.text)throw Error('Invalid category, Unicode span or quoted text.');
    const key=JSON.stringify([s.category,s.start,s.end]);
    if(keys.has(key))throw Error('Duplicate span.');keys.add(key);
  }
  return keys;
}
export function summarize(rows){
  if(!Array.isArray(rows)||rows.length!==60)throw Error('Expected the completed 60-row canonical evidence file.');
  const ids=new Set(),totals={baseline:{tp:0,fp:0,fn:0},transformer:{tp:0,fp:0,fn:0}};
  const hasRetrieval=rows.some(r=>r?.retrieval_spans!==undefined);
  if(hasRetrieval)totals.retrieval={tp:0,fp:0,fn:0};
  let n=0,invalid=0,retrievalInvalid=0;
  for(const r of rows){
    if(!r||typeof r.id!=='string'||ids.has(r.id)||typeof r.text!=='string'||!['TEST','CALIBRATION'].includes(r.split)||r.scored!==(r.split==='TEST'))throw Error('Invalid example, split or duplicate ID.');
    ids.add(r.id);
    if(r.split!=='TEST'){
      if(hasRetrieval){
        if(r.review_status!=='REVIEWED'||!r.reviewer?.trim())throw Error('Retrieval calibration records require author review.');
        spans(r.text,r.gold_spans);
      }
      continue;
    }
    if(r.review_status!=='REVIEWED'||!r.reviewer?.trim())throw Error('All TEST rows require human review and reviewer names.');
    if(!['ok','invalid_response'].includes(r.transformer_status))throw Error('Missing transformer status.');
    const gold=spans(r.text,r.gold_spans);n++;
    for(const method of Object.keys(totals)){
      const pred=spans(r.text,r[method+'_spans']);
      if(method==='transformer'&&r.transformer_status==='invalid_response'&&pred.size)throw Error('Invalid model response must have empty predictions.');
      if(method==='retrieval'){
        if(!['ok','invalid_response'].includes(r.retrieval_status)||(r.retrieval_status==='invalid_response'&&pred.size))throw Error('Invalid retrieval output status.');
        let supports;try{supports=JSON.parse(r.support_ids);}catch{throw Error('Missing retrieval support record.');}
        if(!Array.isArray(supports)||!supports.length||supports.length>3||new Set(supports).size!==supports.length||supports.some(id=>!rows.some(x=>x.id===id&&x.split==='CALIBRATION')))throw Error('Retrieval supports must come only from calibration rows.');
        if(r.retrieval_status==='invalid_response')retrievalInvalid++;
      }
      const tp=[...gold].filter(x=>pred.has(x)).length;
      totals[method].tp+=tp;totals[method].fp+=pred.size-tp;totals[method].fn+=gold.size-tp;
    }
    if(r.transformer_status==='invalid_response')invalid++;
  }
  if(n!==40)throw Error('Expected exactly 40 reviewed TEST rows.');
  return {n,invalid,retrievalInvalid,totals};
}
if(typeof document!=='undefined'){
const input=document.querySelector('#evidence'),status=document.querySelector('#status'),table=document.querySelector('#metrics');
input.addEventListener('change',async()=>{
  table.replaceChildren();
  try{
    const f=input.files[0];if(!f)return;
    if(f.size>10_000_000)throw Error('Maximum evidence size is 10 MB.');
    const result=summarize(JSON.parse(await f.text()));
    const ratio=(a,b)=>b?(a/b).toFixed(3):'n.a.';
    for(const [method,c]of Object.entries(result.totals)){
      const tr=document.createElement('tr');
      for(const text of [method,c.tp,c.fp,c.fn,ratio(c.tp,c.tp+c.fp),ratio(c.tp,c.tp+c.fn),ratio(2*c.tp,2*c.tp+c.fp+c.fn)]){const td=document.createElement('td');td.textContent=String(text);tr.append(td);}
      table.append(tr);
    }
    status.textContent=`Locally imported: ${result.n} reviewed TEST texts. Invalid zero-shot responses: ${result.invalid}.`+(result.totals.retrieval?` Invalid retrieval responses: ${result.retrievalInvalid}.`:'')+' No file uploaded.';
  }catch(e){status.textContent='Could not load this run: '+e.message;}
});
}
