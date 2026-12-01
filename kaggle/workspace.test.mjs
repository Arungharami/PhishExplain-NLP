import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const source=readFileSync(new URL('./workspace.js',import.meta.url),'utf8');
const {summarize,spans}=await import('data:text/javascript;base64,'+Buffer.from(source).toString('base64'));
function fixture(){return Array.from({length:60},(_,i)=>({id:'FIXTURE-'+i,text:'😀 Act now',split:i<20?'CALIBRATION':'TEST',scored:i>=20,review_status:'REVIEWED',reviewer:'Software fixture',gold_spans:'[]',baseline_spans:'[]',transformer_spans:'[]',transformer_status:'ok'}));}
test('Unicode offsets count code points',()=>{assert.equal(spans('😀 Act now',[{category:'urgency',start:2,end:9,text:'Act now'}]).size,1);assert.throws(()=>spans('😀 Act now',[{category:'urgency',start:3,end:10,text:'Act now'}]));});
test('empty negatives do not create true positives',()=>{assert.deepEqual(summarize(fixture()).totals.baseline,{tp:0,fp:0,fn:0});});
test('reject unreviewed or incomplete test data',()=>{const rows=fixture();rows[20].review_status='UNREVIEWED';assert.throws(()=>summarize(rows));assert.throws(()=>summarize([]));});
test('recompute actual mismatches and parsing failures',()=>{const rows=fixture();rows[20].gold_spans=JSON.stringify([{category:'urgency',start:2,end:9,text:'Act now'}]);rows[20].baseline_spans=rows[20].gold_spans;rows[20].transformer_status='invalid_response';const r=summarize(rows);assert.equal(r.totals.baseline.tp,1);assert.equal(r.totals.transformer.fn,1);assert.equal(r.invalid,1);});
test('third method scores only TEST and rejects test-set retrieval supports',()=>{const rows=fixture();for(const r of rows.filter(r=>r.scored)){r.retrieval_spans='[]';r.retrieval_status='ok';r.support_ids='["FIXTURE-0"]';}assert.equal(summarize(rows).totals.retrieval.tp,0);rows[20].support_ids='["FIXTURE-21"]';assert.throws(()=>summarize(rows));});
test('partial retrieval evidence and missing calibration review fail',()=>{const rows=fixture();rows[20].retrieval_spans='[]';rows[20].retrieval_status='ok';rows[20].support_ids='["FIXTURE-0"]';assert.throws(()=>summarize(rows));for(const r of rows.filter(r=>r.scored)){r.retrieval_spans='[]';r.retrieval_status='ok';r.support_ids='["FIXTURE-0"]';}rows[0].review_status='UNREVIEWED';assert.throws(()=>summarize(rows));});
