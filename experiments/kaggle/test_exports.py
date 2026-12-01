import json, tempfile, unittest, zipfile
from pathlib import Path
from exports import export_xlsx
from pipeline import metrics

class Exports(unittest.TestCase):
    def test_actual_workbook_formulas_and_safe_text(self):
        # Software fixture only, never a Kaggle performance record.
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            rows=[]
            for i in range(60):
                scored=i>=20
                row={'id':f'FIXTURE-{i}','text':'=not_a_formula', 'split':'TEST' if scored else 'CALIBRATION',
                     'scored':scored,'reviewer':'fixture','review_status':'REVIEWED','gold_spans':'[]',
                     'baseline_spans':'[]','transformer_spans':'[]','transformer_status':'ok'}
                for m in ['baseline','transformer']:
                    for key in ['tp','fp','fn']:row[m+'_'+key]=1 if scored else ''
                rows.append(row)
            result={m:metrics({'tp':40,'fp':40,'fn':40}) for m in ['baseline','transformer']}
            result.update(corpus_sha256='SOFTWARE FIXTURE',n_test=40,transformer_invalid_test=0)
            for name,obj in [('evidence_canonical.json',rows),('metrics.json',result),('observed_errors.json',[]),('transformer_manifest.json',{'prompt':'fixture only'})]:
                (p/name).write_text(json.dumps(obj))
            output=export_xlsx(p)
            with zipfile.ZipFile(output) as z:
                evidence=z.read('xl/worksheets/sheet1.xml').decode()
                self.assertIn('IFERROR(',evidence)
                self.assertNotIn('<f>not_a_formula',evidence)
                summary=z.read('xl/worksheets/sheet2.xml').decode()
                self.assertIn('SUMIF(',summary)
                self.assertIn('<v>0.5</v>',summary)

    def test_reject_incomplete_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);(p/'evidence_canonical.json').write_text('[]');(p/'metrics.json').write_text('{}')
            with self.assertRaises(ValueError):export_xlsx(p)

if __name__=='__main__':unittest.main()
