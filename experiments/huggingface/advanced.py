"""Hugging Face corpus and leakage-controlled retrieval few-shot extraction.

No dataset class is treated as span gold. Model downloads/inference happen only
when the notebook runs. Public source data are never pushed to a service here.
"""
import json
import random
import re
import time
from collections import Counter
from pathlib import Path
import pipeline as p

DATASET = 'zefang-liu/phishing-email-dataset'
EMBEDDER = 'sentence-transformers/all-MiniLM-L6-v2'
LABELS = ('Safe Email', 'Phishing Email')
TOP_K = 3


def normalized(text):
    return re.sub(r'\s+', ' ', re.sub(r'[^a-z ]', ' ', text.lower())).strip()


def shingles(text):
    words = normalized(text).split()
    return set(zip(words, words[1:], words[2:])) or {tuple(words)}


def select_rows(dataset, ner, revision, license_name):
    """Stratified sample; reject exact/near duplicate adapted templates globally."""
    pools = {label: [] for label in LABELS}
    rejects = Counter()
    for index, row in enumerate(dataset):
        text, label = row.get('Email Text'), row.get('Email Type')
        if label not in pools or not isinstance(text, str) or not 100 <= len(text) <= 2200:
            rejects['schema_or_length'] += 1; continue
        if '<html' in text.lower() or "DON'T DELETE THIS MESSAGE" in text.upper():
            rejects['html_or_mailbox_instruction'] += 1; continue
        if sum(ord(c)<128 for c in text)/len(text) < .95:
            rejects['non_ascii_filter'] += 1; continue
        pools[label].append((index, text))
    chosen, seen, templates = [], set(), []
    for label in LABELS:
        random.Random(p.SEED).shuffle(pools[label])
        group = []
        for index, original in pools[label]:
            adapted = p.redact(original, ner)
            fingerprint = normalized(adapted)
            tokens = shingles(adapted)
            if fingerprint in seen or any(len(tokens&t)/max(len(tokens|t),1) >= .85 for t in templates):
                rejects['duplicate_or_near_duplicate'] += 1; continue
            seen.add(fingerprint); templates.append(tokens)
            group.append({'source_corpus':'Hugging Face / Kaggle mirror',
                          'source_file':DATASET, 'source_row':index, 'source_label':label,
                          'source_text_sha256':p.sha(original), 'text':adapted,
                          'split':'CALIBRATION' if len(group)<10 else 'TEST'})
            if len(group)==30: break
        if len(group)!=30: raise ValueError(f'Only {len(group)} eligible records for {label}. Do not silently change the protocol.')
        chosen.extend(group)
    random.Random(p.SEED).shuffle(chosen)
    for i,row in enumerate(chosen,1):
        row.update(id=f'HFE-{i:03}',privacy_reviewed=False,review_status='UNREVIEWED',
                   reviewer='',gold_spans=None,text_sha256=p.sha(row['text']))
    return {'dataset':DATASET,'dataset_url':f'https://huggingface.co/datasets/{DATASET}',
            'dataset_revision':revision,'prepared_at':p.utc(),'seed':p.SEED,
            'license_note':f'Hub dataset card declares {license_name}; see card attribution and original Kaggle terms.',
            'source_files':[{'repository':DATASET,'revision':revision,'upstream':'https://www.kaggle.com/datasets/subhajournal/phishingemails'}],
            'status':'AUTOMATIC_REDACTION_REQUIRES_AUTHOR_PRIVACY_REVIEW',
            'selection':{'n':60,'calibration':20,'test':40,'class_balance':'30 per source class',
                         'near_duplicate_rule':'adapted lowercase alphabetic word-trigram Jaccard >= 0.85',
                         'rejections':dict(rejects)},
            'limitations':['Source classes may mix spam and phishing','No source time split',
                           'Word-trigram deduplication does not eliminate semantic or pretraining overlap',
                           'ASCII heuristic is not language identification','Adapted text differs from source'],
            'examples':chosen}


def prepare_hub(output, ner):
    from datasets import load_dataset
    from huggingface_hub import HfApi
    info = HfApi().dataset_info(DATASET)
    card = info.card_data.to_dict() if info.card_data is not None else {}
    license_name = card.get('license')
    if license_name != 'lgpl-3.0':
        raise ValueError(f'Dataset license metadata changed ({license_name!r}); inspect the card before updating the protocol.')
    dataset = load_dataset(DATASET, revision=info.sha, split='train')
    if not {'Email Text','Email Type'} <= set(dataset.column_names):
        raise ValueError(f'Dataset schema changed: {dataset.column_names}')
    package = select_rows(dataset, ner, info.sha, license_name)
    package['dataset_fingerprint'] = dataset._fingerprint
    output = Path(output);output.mkdir(exist_ok=True,parents=True)
    p.dump(output/'annotation_input.json',package)
    p.dump(output/'dataset_manifest.json',{k:v for k,v in package.items() if k!='examples'})
    return package


def support_rows(frozen, reviewed):
    gold=p.load_gold(frozen,reviewed)
    calibration=[r for r in frozen['examples'] if r['split']=='CALIBRATION']
    if len(calibration)!=20 or any(r['id'] not in gold for r in calibration):
        raise ValueError('Retrieval method requires all 20 CALIBRATION texts to be author-annotated before test inference.')
    return [{**r,'spans':gold[r['id']]} for r in calibration]


def quote_gold(row):
    result=[]
    for span in p.validate_spans(row['text'],row['spans']):
        positions=[];start=0
        while True:
            at=row['text'].find(span['text'],start)
            if at<0:break
            positions.append(at);start=at+1
        result.append({'category':span['category'],'text':span['text'],
                       'occurrence':positions.index(span['start'])})
    return {'spans':result}


def rank_support(query_vector, vectors, supports):
    import numpy as np
    scores=np.asarray(vectors)@np.asarray(query_vector)
    return sorted(range(len(supports)),key=lambda i:(-float(scores[i]),supports[i]['id']))


def encode_complete(model, texts):
    """Embed all words via nonoverlapping 192-wordpiece chunks, not just prefix."""
    import numpy as np
    pooled=[]
    for text in texts:
        ids=model.tokenizer.encode(text,add_special_tokens=False,truncation=False)
        chunks=[ids[i:i+192] for i in range(0,len(ids),192)] or [[]]
        sentences=[model.tokenizer.decode(chunk,skip_special_tokens=True) for chunk in chunks]
        vectors=model.encode(sentences,normalize_embeddings=True,show_progress_bar=False)
        v=np.average(vectors,axis=0,weights=[max(len(c),1) for c in chunks])
        pooled.append(v/max(np.linalg.norm(v),1e-12))
    return np.asarray(pooled)


def messages_for(row, ranked, supports, tokenizer):
    messages=[{'role':'system','content':p.PROMPT}]
    used=[]
    target={'role':'user','content':'EMAIL DATA\n'+row['text']}
    for index in ranked:
        support=supports[index]
        pair=[{'role':'user','content':'EMAIL DATA\n'+support['text']},
              {'role':'assistant','content':json.dumps(quote_gold(support),ensure_ascii=False)}]
        candidate=messages+pair+[target]
        if len(tokenizer.apply_chat_template(candidate,tokenize=True,add_generation_prompt=True))<=4096:
            messages+=pair;used.append(support['id'])
        if len(used)==TOP_K:break
    if not used:raise ValueError('No calibration example fits the fixed prompt budget; do not truncate test text.')
    return messages+[target],used


def run_transformers(frozen, reviewed, output):
    import torch, transformers
    from transformers import AutoTokenizer, AutoModelForCausalLM, set_seed
    from sentence_transformers import SentenceTransformer
    from huggingface_hub import HfApi
    if not torch.cuda.is_available():raise RuntimeError('Choose a Colab T4 GPU before model inference.')
    supports=support_rows(frozen,reviewed)
    output=Path(output);output.mkdir(exist_ok=True,parents=True)
    api=HfApi();revision=api.model_info(p.MODEL).sha;embedding_revision=api.model_info(EMBEDDER).sha
    set_seed(p.SEED)
    encoder=SentenceTransformer(EMBEDDER,revision=embedding_revision,device='cpu')
    support_vectors=encode_complete(encoder,[r['text'] for r in supports])
    test=[r for r in frozen['examples'] if r['split']=='TEST']
    query_vectors=encode_complete(encoder,[r['text'] for r in test])
    ranked={r['id']:rank_support(v,support_vectors,supports) for r,v in zip(test,query_vectors)}
    tokenizer=AutoTokenizer.from_pretrained(p.MODEL,revision=revision)
    model=AutoModelForCausalLM.from_pretrained(p.MODEL,revision=revision,torch_dtype=torch.float16,device_map='auto').eval()
    manifest={'model':p.MODEL,'model_revision':revision,'embedding_model':EMBEDDER,
              'embedding_revision':embedding_revision,'embedding_chunks':'192 wordpieces, weighted mean normalized vectors',
              'seed':p.SEED,'do_sample':False,'max_input_tokens':4096,'max_new_tokens':768,
              'retrieval_max_k':TOP_K,'retrieval_pool':'20 author-reviewed CALIBRATION texts only',
              'prompt':p.PROMPT,'prompt_sha256':p.sha(p.PROMPT),'corpus_sha256':frozen['corpus_sha256'],
              'transformers_version':transformers.__version__,'torch_version':torch.__version__,
              'device':torch.cuda.get_device_name(0),'started_at':p.utc(),
              'postprocessor':'strict JSON -> exact quotes and occurrence -> Unicode code-point offsets; invalid response -> flagged empty spans'}
    outputs={'transformer':{},'retrieval':{}}
    previous_path=output/'transformer_manifest.json'
    if previous_path.exists():
        previous=json.loads(previous_path.read_text())
        identity=('model_revision','embedding_revision','corpus_sha256','prompt_sha256','seed','max_input_tokens','max_new_tokens','retrieval_max_k','device','torch_version','transformers_version','embedding_chunks')
        if any(previous.get(key)!=manifest[key] for key in identity):
            raise ValueError('Existing outputs belong to different revisions/settings. Choose a new output directory.')
        for method in outputs:
            checkpoint=output/f'raw_{method}_outputs.json'
            if checkpoint.exists():outputs[method]=json.loads(checkpoint.read_text())
    elif any((output/f'raw_{method}_outputs.json').exists() for method in outputs):
        raise ValueError('Unversioned checkpoint found. Choose a clean output directory.')
    p.dump(previous_path,manifest)
    for method in outputs:
        rows=frozen['examples'] if method=='transformer' else test
        for row in rows:
            if method=='retrieval':messages,used=messages_for(row,ranked[row['id']],supports,tokenizer)
            else:messages=[{'role':'system','content':p.PROMPT},{'role':'user','content':'EMAIL DATA\n'+row['text']}];used=[]
            message_hash=p.sha(json.dumps(messages,ensure_ascii=False,sort_keys=True))
            cached=outputs[method].get(row['id'])
            if cached and cached.get('messages_sha256')==message_hash and cached.get('input_sha256')==p.sha(row['text']):
                p.validate_spans(row['text'],cached['spans'])
                print(method,row['id'],'restored from matching checkpoint');continue
            encoded=tokenizer.apply_chat_template(messages,tokenize=True,add_generation_prompt=True,return_dict=True,return_tensors='pt').to(model.device)
            if encoded['input_ids'].shape[-1]>4096:raise ValueError('Frozen input exceeds 4096 tokens; no silent truncation.')
            torch.cuda.synchronize();started=time.perf_counter()
            with torch.inference_mode():generated=model.generate(**encoded,max_new_tokens=768,do_sample=False,pad_token_id=tokenizer.eos_token_id)
            torch.cuda.synchronize();seconds=time.perf_counter()-started
            raw=tokenizer.decode(generated[0,encoded['input_ids'].shape[-1]:],skip_special_tokens=True).strip()
            try:spans=p.parse_model_output(row['text'],raw);status='ok';error=''
            except (ValueError,TypeError,KeyError,AttributeError) as exc:spans=[];status='invalid_response';error=str(exc)
            record={'spans':spans,'status':status,'error':error,'raw_response':raw,
                    'input_sha256':p.sha(row['text']),'support_ids':used,
                    'input_tokens':int(encoded['input_ids'].shape[-1]),'generated_tokens':int(generated.shape[-1]-encoded['input_ids'].shape[-1]),
                    'generation_seconds':seconds,'messages':messages,'messages_sha256':message_hash}
            outputs[method][row['id']]=record
            p.dump(output/f'raw_{method}_outputs.json',outputs[method])
            print(method,row['id'],status,round(seconds,2),'seconds')
    manifest['completed_at']=p.utc();p.dump(output/'transformer_manifest.json',manifest)
    del model;torch.cuda.empty_cache()
    return outputs['transformer'],outputs['retrieval'],manifest


def bootstrap_delta(counts_a,counts_b,n=2000,seed=p.SEED):
    if len(counts_a)!=len(counts_b) or not counts_a:raise ValueError('Paired nonempty rows required.')
    rng=random.Random(seed);deltas=[]
    for _ in range(n):
        indexes=rng.choices(range(len(counts_a)),k=len(counts_a))
        pooled=[]
        for rows in (counts_a,counts_b):
            c={k:sum(rows[i][k] for i in indexes) for k in ('tp','fp','fn')}
            pooled.append(p.metrics(c)['micro_f1'])
        if all(v is not None for v in pooled):deltas.append(pooled[1]-pooled[0])
    if not deltas:return {'low':None,'high':None,'valid_replicates':0,'requested_replicates':n}
    deltas.sort()
    return {'low':deltas[int(.025*(len(deltas)-1))],'high':deltas[int(.975*(len(deltas)-1))],
            'valid_replicates':len(deltas),'requested_replicates':n,'definition':'paired percentile 95% interval, method B minus A; not a significance guarantee'}


def evaluate_three(frozen, reviewed, base, zero, retrieval, manifest, output):
    output=Path(output);gold=p.load_gold(frozen,reviewed)
    test=[r for r in frozen['examples'] if r['split']=='TEST']
    if set(retrieval)!={r['id'] for r in test}:raise ValueError('Retrieval requires exactly the frozen TEST IDs.')
    results,errors=p.evaluate(frozen,reviewed,base,zero,manifest,output)
    evidence=json.loads((output/'evidence_canonical.json').read_text())
    totals=Counter(tp=0,fp=0,fn=0);per_method={m:[] for m in ('baseline','transformer','retrieval')}
    calibration_ids={r['id'] for r in frozen['examples'] if r['split']=='CALIBRATION'}
    for row in evidence:
        rid=row['id']
        if row['split']!='TEST':continue
        item=retrieval[rid];p.validate_spans(row['text'],item['spans'])
        if item.get('input_sha256')!=p.sha(row['text']):raise ValueError('Retrieval text changed.')
        if not item.get('support_ids') or not set(item['support_ids'])<=calibration_ids:raise ValueError('Retrieval support leakage or missing provenance.')
        if item.get('status') not in ('ok','invalid_response') or (item['status']=='invalid_response' and item['spans']):raise ValueError('Invalid retrieval output status.')
        c=p.counts(gold[rid],item['spans']);totals.update(c)
        row.update(retrieval_spans=json.dumps(item['spans'],ensure_ascii=False),retrieval_status=item['status'],
                   support_ids=json.dumps(item['support_ids']))
        for key,value in c.items():row['retrieval_'+key]=value
        for method in per_method:per_method[method].append({k:row[f'{method}_{k}'] for k in ('tp','fp','fn')})
        if c['fp'] or c['fn']:errors.append({'id':rid,'method':'retrieval',**c,'text':row['text'],'gold':gold[rid],'prediction':item['spans'],'author_explanation':''})
    results['retrieval']=p.metrics(dict(totals))
    results['retrieval_invalid_test']=sum(retrieval[r['id']]['status']!='ok' for r in test)
    results['paired_bootstrap']={f'{a}_to_{b}':bootstrap_delta(per_method[a],per_method[b]) for a,b in [('baseline','transformer'),('transformer','retrieval')]}
    results['generation_latency_seconds_mean']={m:sum(outputs[r['id']]['generation_seconds'] for r in test)/len(test) for m,outputs in [('transformer',zero),('retrieval',retrieval)]}
    results['limitations']+=frozen.get('limitations',[])
    p.dump(output/'evidence_canonical.json',evidence);p.dump(output/'metrics.json',results);p.dump(output/'observed_errors.json',errors)
    import csv
    fields=list(dict.fromkeys(k for row in evidence for k in row))
    with (output/'evidence.csv').open('w',newline='',encoding='utf-8-sig') as stream:
        writer=csv.DictWriter(stream,fieldnames=fields);writer.writeheader()
        for row in evidence:
            writer.writerow({k:("'"+v if isinstance(v,str) and v[:1] in '=+-@' else v) for k,v in row.items()})
    p.dump(output/'three_way_manifest.json',{'dataset_revision':frozen.get('dataset_revision'),'corpus_sha256':frozen['corpus_sha256'],
           'advanced_code_sha256':p.sha(Path(__file__).read_bytes()),'transformer_manifest':manifest,'results_sha256':p.sha((output/'metrics.json').read_bytes())})
    return results,errors
