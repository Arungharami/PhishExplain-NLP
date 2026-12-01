"""Export actual evaluated records; never create gold labels or predictions."""
import json
from pathlib import Path


def export_xlsx(directory):
    import xlsxwriter
    root = Path(directory)
    rows = json.loads((root / 'evidence_canonical.json').read_text())
    metrics = json.loads((root / 'metrics.json').read_text())
    if len(rows) != 60 or sum(r['scored'] is True for r in rows) != 40:
        raise ValueError('Expected 60 records, including exactly 40 scored TEST rows.')
    keys = ['id','split','text','reviewer','review_status','gold_spans','baseline_spans',
            'transformer_spans','transformer_status','scored',
            'baseline_tp','baseline_fp','baseline_fn','transformer_tp','transformer_fp','transformer_fn']
    target = root / 'PhishExplain_Actual_Evidence.xlsx'
    with xlsxwriter.Workbook(target, {'strings_to_formulas':False,'strings_to_urls':False}) as book:
        head = book.add_format({'bold':True,'bg_color':'#E7EDF2','text_wrap':True})
        wrap = book.add_format({'text_wrap':True,'valign':'top'})
        rate = book.add_format({'num_format':'0.000'})
        sheet = book.add_worksheet('Evidence')
        extra = ['baseline_precision','baseline_recall','baseline_f1','transformer_precision',
                 'transformer_recall','transformer_f1','author_error_explanation']
        sheet.write_row(0,0,keys+extra,head)
        sheet.freeze_panes(1,3);sheet.autofilter(0,0,len(rows),len(keys+extra)-1)
        sheet.set_column(0,1,17);sheet.set_column(2,2,65,wrap)
        sheet.set_column(3,4,20);sheet.set_column(5,7,48,wrap)
        sheet.set_column(8,22,20);sheet.set_column(22,22,65,wrap)
        totals = {m:{k:0 for k in ('tp','fp','fn')} for m in ('baseline','transformer')}
        for index,row in enumerate(rows,1):
            sheet.set_row(index,90)
            sheet.write_row(index,0,[row.get(k,'') for k in keys])
            excel = index+1
            for m,cols,start in [('baseline',('K','L','M'),16),('transformer',('N','O','P'),19)]:
                tp,fp,fn=cols
                formulas=[f'{tp}{excel}/({tp}{excel}+{fp}{excel})',
                          f'{tp}{excel}/({tp}{excel}+{fn}{excel})',
                          f'2*{tp}{excel}/(2*{tp}{excel}+{fp}{excel}+{fn}{excel})']
                if row['scored']:
                    for key in ('tp','fp','fn'):
                        value=row[f'{m}_{key}']
                        if not isinstance(value,int) or value<0:raise ValueError('Invalid count in actual evidence.')
                        totals[m][key]+=value
                    counts=[row[f'{m}_{k}'] for k in ('tp','fp','fn')]
                    a,b,c=counts
                    values=[a/(a+b) if a+b else 'n.a.',a/(a+c) if a+c else 'n.a.',
                            2*a/(2*a+b+c) if 2*a+b+c else 'n.a.']
                    for j,(formula,value) in enumerate(zip(formulas,values)):
                        sheet.write_formula(index,start+j,f'=IFERROR({formula},"n.a.")',rate,value)
            sheet.write_string(index,22,'')
        summary=book.add_worksheet('Summary');summary.set_column(0,0,30);summary.set_column(1,6,20)
        summary.write_row(0,0,['Actual evaluated corpus',metrics['corpus_sha256']])
        summary.write_row(2,0,['Method','TP','FP','FN','Precision','Recall','Micro-F1'],head)
        for i,m in enumerate(('baseline','transformer'),3):
            summary.write_string(i,0,m)
            for j,(key,col) in enumerate(zip(('tp','fp','fn'),('K','L','M') if m=='baseline' else ('N','O','P')),1):
                summary.write_formula(i,j,f'=SUMIF(Evidence!$J$2:$J$61,TRUE,Evidence!{col}2:{col}61)',None,totals[m][key])
            r=i+1
            for j,(formula,key) in enumerate([(f'B{r}/(B{r}+C{r})','precision'),(f'B{r}/(B{r}+D{r})','recall'),(f'2*B{r}/(2*B{r}+C{r}+D{r})','micro_f1')],4):
                summary.write_formula(i,j,f'=IFERROR({formula},"n.a.")',rate,metrics[m][key] if metrics[m][key] is not None else 'n.a.')
        summary.write_row(7,0,['Held-out TEST texts',metrics['n_test']])
        summary.write_row(8,0,['Invalid transformer TEST responses',metrics['transformer_invalid_test']])
        summary.write_row(10,0,['Scoring','Exact category + Unicode code-point span; pooled TEST counts'])
        summary.write_row(12,0,['GitHub','https://github.com/Arungharami/PhishExplain-NLP'])
        summary.write_row(13,0,['Demo','https://phishexplain-nlp.vercel.app'])
        if 'retrieval' in metrics:
            third=book.add_worksheet('Retrieval evidence')
            third.set_column(0,0,16);third.set_column(1,3,55,wrap);third.set_column(4,10,18)
            third.write_row(0,0,['id','text','gold_spans','retrieval_spans','TP','FP','FN','Precision','Recall','F1','support_ids'],head)
            third.freeze_panes(1,1)
            tests=[r for r in rows if r['scored']]
            for i,row in enumerate(tests,1):
                third.write_row(i,0,[row['id'],row['text'],row['gold_spans'],row['retrieval_spans'],
                                      row['retrieval_tp'],row['retrieval_fp'],row['retrieval_fn']])
                a,b,c=(row['retrieval_'+k] for k in ('tp','fp','fn'));r=i+1
                for j,(formula,val) in enumerate([(f'E{r}/(E{r}+F{r})',a/(a+b) if a+b else 'n.a.'),
                   (f'E{r}/(E{r}+G{r})',a/(a+c) if a+c else 'n.a.'),
                   (f'2*E{r}/(2*E{r}+F{r}+G{r})',2*a/(2*a+b+c) if 2*a+b+c else 'n.a.')],7):
                    third.write_formula(i,j,f'=IFERROR({formula},"n.a.")',rate,val)
                third.write_string(i,10,row['support_ids']);third.set_row(i,90)
            summary.write_string(5,0,'retrieval')
            for j,(key,col) in enumerate(zip(('tp','fp','fn'),('E','F','G')),1):
                summary.write_formula(5,j,f"=SUM('Retrieval evidence'!{col}2:{col}41)",None,metrics['retrieval'][key])
            for j,(formula,key) in enumerate([('B6/(B6+C6)','precision'),('B6/(B6+D6)','recall'),('2*B6/(2*B6+C6+D6)','micro_f1')],4):
                summary.write_formula(5,j,f'=IFERROR({formula},"n.a.")',rate,metrics['retrieval'][key] if metrics['retrieval'][key] is not None else 'n.a.')
            uncertainty=book.add_worksheet('Uncertainty')
            uncertainty.set_column(0,0,35);uncertainty.set_column(1,4,24)
            uncertainty.write_row(0,0,['Comparison','95% low','95% high','Valid samples','Requested samples'],head)
            for i,(name,interval) in enumerate(metrics.get('paired_bootstrap',{}).items(),1):
                uncertainty.write_row(i,0,[name,interval['low'],interval['high'],interval['valid_replicates'],interval['requested_replicates']])
            uncertainty.write_row(5,0,['Definition','Paired percentile bootstrap of pooled exact-span micro-F1 differences'])
            uncertainty.write_row(6,0,['Limitation','Small adapted corpus; interval is descriptive and does not validate production performance'])
        errors=book.add_worksheet('Observed errors');errors.set_column(0,1,20);errors.set_column(2,6,60,wrap)
        errors.write_row(0,0,['id','method','text','gold','prediction','author_explanation','course_concept'],head)
        for i,e in enumerate(json.loads((root/'observed_errors.json').read_text()),1):
            errors.write_row(i,0,[e['id'],e['method'],e['text'],json.dumps(e['gold'],ensure_ascii=False),json.dumps(e['prediction'],ensure_ascii=False),'',''])
        errors.freeze_panes(1,2)
        settings=book.add_worksheet('Run settings');settings.set_column(0,0,28);settings.set_column(1,1,110,wrap)
        manifest=json.loads((root/'transformer_manifest.json').read_text())
        settings.write_row(0,0,['Setting','Actual run value'],head)
        for i,(key,value) in enumerate(manifest.items(),1):settings.write_row(i,0,[key,json.dumps(value,ensure_ascii=False) if not isinstance(value,str) else value])
    return target
