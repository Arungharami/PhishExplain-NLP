import copy
import json
import unittest
import tempfile
from pathlib import Path
import pipeline as p

class Tests(unittest.TestCase):
    def test_exact_counts(self):
        a={'category':'url','start':0,'end':3,'text':'abc'}
        self.assertEqual(p.counts([a],[a]),{'tp':1,'fp':0,'fn':0})
        self.assertEqual(p.counts([a],[]),{'tp':0,'fp':0,'fn':1})
    def test_boundary_is_error(self):
        a={'category':'urgency','start':0,'end':3,'text':'Act'}
        b={**a,'end':7,'text':'Act now'}
        self.assertEqual(p.counts([a],[b]),{'tp':0,'fp':1,'fn':1})
    def test_empty_not_true_positive(self):
        self.assertEqual(p.counts([],[]),{'tp':0,'fp':0,'fn':0})
        self.assertIsNone(p.metrics({'tp':0,'fp':0,'fn':0})['micro_f1'])
    def test_f1(self):
        self.assertAlmostEqual(p.metrics({'tp':3,'fp':1,'fn':2})['micro_f1'],6/9)
    def test_alignment_rejected(self):
        with self.assertRaises(ValueError): p.validate_spans('abc',[{'category':'url','text':'abc','start':1,'end':3}])
    def test_duplicate_rejected(self):
        s={'category':'url','text':'abc','start':0,'end':3}
        with self.assertRaises(ValueError): p.validate_spans('abc',[s,s])
    def test_occurrences(self):
        raw=json.dumps({'spans':[{'category':'urgency','text':'now','occurrence':1}]})
        self.assertEqual(p.parse_model_output('now and now',raw)[0]['start'],8)
    def test_unicode(self):
        raw=json.dumps({'spans':[{'category':'urgency','text':'now','occurrence':0}]})
        self.assertEqual(p.parse_model_output('😀 now',raw)[0]['start'],2)
    def test_nonexistent_quote(self):
        with self.assertRaises(ValueError):p.parse_model_output('hello',json.dumps({'spans':[{'category':'urgency','text':'now','occurrence':0}]}))
    def test_fenced_json_rejected(self):
        with self.assertRaises(ValueError): p.parse_model_output('hello','```json\n{"spans":[]}\n```')
    def test_bad_schema(self):
        with self.assertRaises(ValueError): p.parse_model_output('hello','{"spans":[],"other":1}')
    def test_redaction(self):
        text=p.redact('From: Person <someone@real.org>\nVisit https://actual.org/user/person?id=123. Email a@b.org or +1 (561) 555-1212')
        self.assertNotIn('someone@real.org',text);self.assertNotIn('a@b.org',text);self.assertNotIn('actual.org',text)
        self.assertIn('https://link-1.example/path.',text);self.assertIn('[NUMBER]',text)
    def test_baseline_unicode_alignment(self):
        text='😀 Enter your password at https://safe.example.'
        out=p.baseline({'examples':[{'id':'X','text':text}]},Path(__file__).parent/'engine.js')['X']
        self.assertEqual(out[0]['start'],25 if out[0]['category']=='url' else 2)
        p.validate_spans(text,out)
    def test_no_unreviewed_gold(self):
        row={'id':'X','text':'hello','split':'TEST','privacy_reviewed':True,'review_status':'UNREVIEWED','gold_spans':None}
        with self.assertRaises(ValueError): p.load_gold({'examples':[row]},{'examples':[row]})
    def test_after_freeze_text_change(self):
        row={'id':'X','text':'hello','split':'TEST','privacy_reviewed':True,'review_status':'REVIEWED','reviewer':'Author','gold_spans':[]}
        other=copy.deepcopy(row);other['text']='changed'
        with self.assertRaises(ValueError): p.load_gold({'examples':[row]},{'examples':[other]})
    def test_valid_zero_gold(self):
        row={'id':'X','text':'hello','split':'TEST','privacy_reviewed':True,'review_status':'REVIEWED','reviewer':'Author','gold_spans':[]}
        self.assertEqual(p.load_gold({'examples':[row]},{'examples':[row]}),{'X':[]})
    def test_csv_sampling_and_freezing(self):
        import csv
        class NoEntities:
            def __call__(self,text):
                class Doc: ents=[]
                return Doc()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for name in ['Nazario.csv','SpamAssasin.csv']:
                with (root/name).open('w',newline='') as f:
                    w=csv.DictWriter(f,fieldnames=['subject','body','label']);w.writeheader()
                    for i in range(35):
                        w.writerow({'subject':f'{name} example {i}', 'body':f'Test fixture item {i} '+('ordinary text for software validation. '*5), 'label':1 if name=='Nazario.csv' else 0})
            sample=p.prepare(root,root/'out',NoEntities(),'SOFTWARE TEST FIXTURE ONLY')
            self.assertEqual(len(sample['examples']),60)
            self.assertEqual(p.Counter(r['split'] for r in sample['examples']),{'TEST':40,'CALIBRATION':20})
            with self.assertRaises(ValueError):p.freeze(sample,root/'frozen.json')
            for r in sample['examples']:r['privacy_reviewed']=True
            frozen=p.freeze(sample,root/'frozen.json')
            self.assertTrue(frozen['corpus_sha256'])
            self.assertNotIn('gold_spans',frozen['examples'][0])
    def test_full_export_with_failed_model_response(self):
        rows=[]
        for i in range(60):
            text='Act now' if i==20 else f'Software fixture message {i}'
            spans=[{'category':'urgency','text':'Act now','start':0,'end':7}] if i==20 else []
            rows.append({'id':f'TEST-{i}','text':text,'split':'CALIBRATION' if i<20 else 'TEST',
                         'privacy_reviewed':True,'review_status':'REVIEWED','reviewer':'Software fixture, not author gold',
                         'gold_spans':spans})
        reviewed={'examples':rows}
        frozen={'examples':rows,'corpus_sha256':'TEST-HASH','license_note':'TEST ONLY','source_files':[]}
        base=p.baseline(frozen,Path(__file__).parent/'engine.js')
        llm={r['id']:{'spans':[],'status':'invalid_response' if i==20 else 'ok','input_sha256':p.sha(r['text'])} for i,r in enumerate(rows)}
        with tempfile.TemporaryDirectory() as tmp:
            results,errors=p.evaluate(frozen,reviewed,base,llm,{'corpus_sha256':'TEST-HASH'},tmp)
            self.assertEqual(results['n_test'],40)
            self.assertEqual(results['transformer_invalid_test'],1)
            self.assertEqual(results['baseline']['micro_f1'],1)
            self.assertEqual(results['transformer']['micro_f1'],0)
            self.assertEqual(results['transformer']['fn'],1)
            with (Path(tmp)/'evidence.csv').open(encoding='utf-8-sig') as stream:
                self.assertEqual(len(list(__import__('csv').DictReader(stream))),60)
            self.assertTrue((Path(tmp)/'experiment_manifest.json').exists())
            broken=dict(llm);broken.pop(rows[0]['id'])
            with self.assertRaises(ValueError):p.evaluate(frozen,reviewed,base,broken,{'corpus_sha256':'TEST-HASH'},tmp)

if __name__=='__main__':unittest.main()
