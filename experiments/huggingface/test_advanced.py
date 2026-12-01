import copy,json,tempfile,unittest
from collections import Counter
from pathlib import Path
import advanced as a
import pipeline as p

class Advanced(unittest.TestCase):
    def test_stratified_selection_and_global_duplicates(self):
        import random,string
        rng=random.Random(89);dataset=[]
        for label in a.LABELS:
            for i in range(35):
                text=' '.join(''.join(rng.choices(string.ascii_lowercase,k=8)) for _ in range(30))
                dataset.append({'Email Text':text,'Email Type':label})
        dataset.append(dict(dataset[0]))
        one=a.select_rows(dataset,None,'FIXTURE-REVISION','lgpl-3.0')
        two=a.select_rows(dataset,None,'FIXTURE-REVISION','lgpl-3.0')
        self.assertEqual([(r['source_row'],r['split']) for r in one['examples']],[(r['source_row'],r['split']) for r in two['examples']])
        self.assertEqual(Counter(r['split'] for r in one['examples']),{'CALIBRATION':20,'TEST':40})
        self.assertEqual(Counter(r['source_label'] for r in one['examples']),dict.fromkeys(a.LABELS,30))
        self.assertEqual(len({a.normalized(r['text']) for r in one['examples']}),60)

    def test_quote_occurrence_and_unicode(self):
        row={'text':'😀 now now','spans':[{'category':'urgency','text':'now','start':6,'end':9}]}
        answer=a.quote_gold(row)
        self.assertEqual(answer['spans'][0]['occurrence'],1)
        self.assertEqual(p.parse_model_output(row['text'],json.dumps(answer)),row['spans'])

    def test_near_duplicate_template(self):
        x=a.shingles('Please enter your password at [LINK] before noon')
        y=a.shingles('PLEASE ENTER YOUR PASSWORD at [LINK] before noon!')
        self.assertEqual(x,y)

    def test_bootstrap_pairs_and_undefined(self):
        rows=[{'tp':1,'fp':1,'fn':0} for _ in range(4)]
        interval=a.bootstrap_delta(rows,rows,n=50)
        self.assertEqual(interval['low'],0);self.assertEqual(interval['high'],0)
        empty=[{'tp':0,'fp':0,'fn':0}]
        self.assertEqual(a.bootstrap_delta(empty,empty,n=20)['valid_replicates'],0)
        with self.assertRaises(ValueError):a.bootstrap_delta(rows,empty)

    def test_support_pool_never_contains_test(self):
        rows=[]
        for i in range(60):
            rows.append({'id':f'F-{i}','text':f'Fixture {i}','split':'CALIBRATION' if i<20 else 'TEST',
                         'reviewer':'Software fixture','review_status':'REVIEWED','privacy_reviewed':True,'gold_spans':[]})
        supports=a.support_rows({'examples':rows},{'examples':rows})
        self.assertEqual(len(supports),20)
        self.assertTrue(all(r['split']=='CALIBRATION' for r in supports))
        broken=copy.deepcopy(rows);broken[0]['review_status']='UNREVIEWED'
        with self.assertRaises(ValueError):a.support_rows({'examples':rows},{'examples':broken})

    def test_full_three_way_export(self):
        rows=[]
        for i in range(60):
            text='Act now' if i==20 else f'Software fixture message {i}'
            gold=[{'category':'urgency','text':'Act now','start':0,'end':7}] if i==20 else []
            rows.append({'id':f'F-{i}','text':text,'split':'CALIBRATION' if i<20 else 'TEST',
                         'privacy_reviewed':True,'review_status':'REVIEWED','reviewer':'Fixture only','gold_spans':gold})
        frozen={'examples':rows,'corpus_sha256':'FIXTURE','license_note':'FIXTURE','source_files':[]}
        base=p.baseline(frozen,Path(__file__).parent/'engine.js')
        zero={r['id']:{'spans':[],'status':'ok','input_sha256':p.sha(r['text']),'generation_seconds':1} for r in rows}
        third={r['id']:{**zero[r['id']],'spans':r['gold_spans'],'support_ids':['F-0']} for r in rows if r['split']=='TEST'}
        with tempfile.TemporaryDirectory() as tmp:
            manifest={'corpus_sha256':'FIXTURE'};p.dump(Path(tmp)/'transformer_manifest.json',manifest)
            result,errors=a.evaluate_three(frozen,{'examples':rows},base,zero,third,manifest,tmp)
            self.assertEqual(result['retrieval']['micro_f1'],1)
            self.assertEqual(result['transformer']['micro_f1'],0)
            from exports import export_xlsx
            import zipfile
            with zipfile.ZipFile(export_xlsx(tmp)) as z:
                self.assertIn('Retrieval evidence',z.read('xl/workbook.xml').decode())
                self.assertIn('Uncertainty',z.read('xl/workbook.xml').decode())
            third['F-20']['support_ids']=['F-21']
            with self.assertRaises(ValueError):a.evaluate_three(frozen,{'examples':rows},base,zero,third,manifest,tmp)

if __name__=='__main__':unittest.main()
