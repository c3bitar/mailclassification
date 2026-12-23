"""Offline integration tests. No real IMAP, AV or mail store."""
import hashlib
import importlib.util
from contextlib import closing
from pathlib import Path
import runpy
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch, Mock

SERVER = Path(__file__).resolve().parents[1] / 'server'
spec = importlib.util.spec_from_file_location('review',SERVER/'review.py')
rv = importlib.util.module_from_spec(spec)
ph = Mock(DB='/unused/phishing.sqlite3',EXTERNAL={'DBL_PHISH'},LOCAL={'PHISHING'})
with patch.dict(sys.modules,{'phishing':ph}), patch.object(runpy,'run_path',return_value={'eligible':None}):
    spec.loader.exec_module(rv)

class Review(unittest.TestCase):
    def setUp(self):
        self.account = 'box@example.org'
        self.raw = b'Subject: invoice\n\nTest'
        self.c = dict(folder='Spam',score=95,base=75,account=rv.identity(self.account),
                      storage=rv.identity('storage'),digest=hashlib.sha384(self.raw).hexdigest())
        self.batch = dict(run=11,at=int(time.time()),proposals=[self.c])
        self.item = {'uid':'11','mailbox-guid':'guid','storageid':'storage','flags':''}
        ph.reset_mock()
        ph.features.return_value = (None,False)
        ph.classify.return_value = False

    def test_boundary(self):
        for key,value in [('folder','Spam.Hide'),('folder','Phishing'),('folder','Trash'),
                          ('folder','Phishing.Hide'),('account','other'),('storage','bad'),('score',59),
                          ('base',120)]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                rv.validate_batch(dict(self.batch,proposals=[dict(self.c,**{key:value})]))
        with self.assertRaises(ValueError):
            rv.validate_batch(dict(self.batch,at=1))

    def test_scanner(self):
        with patch.object(rv,'scan') as scan, patch.object(rv,'clean_av',return_value=True) as av:
            scan.return_value = dict(symbols=['PYZOR'],is_skipped=False)
            for base,result in [(70,'high_80'),(69,'below_threshold')]:
                self.assertEqual(rv.hybrid_check(self.raw,dict(self.c,base=base)),result)
            av.return_value = False
            self.assertEqual(rv.hybrid_check(self.raw,self.c),'av_hold')
            av.return_value = True
            for symbols in [[],['CLAM_VIRUS'],['CLAMAV_VIRUS','PYZOR']]:
                scan.return_value = dict(symbols=symbols,is_skipped=False)
                self.assertEqual(rv.hybrid_check(self.raw,self.c),'incomplete')
            scan.return_value = dict(symbols=['PYZOR'],is_skipped=True)
            self.assertEqual(rv.hybrid_check(self.raw,self.c),'incomplete')
            self.assertEqual(rv.hybrid_check(b'different',self.c),'changed')
            ph.classify.assert_not_called()

    def test_correction(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(rv,'scan') as scan:
            ph.DB = tmp+'/phishing.sqlite3'
            with closing(sqlite3.connect(ph.DB)) as db, db:
                db.execute('create table model(k,label,expires)')
                db.execute("insert into model values('case','correct',?)",(time.time()+600,))
            ph.features.return_value = ('case',False)
            self.assertEqual(rv.hybrid_check(self.raw,self.c),'corrected')
            scan.assert_not_called()

    def test_no_location_training(self):
        for manual in [True,False]:
            rv.evaluate(self.raw,dict(symbols=['PYZOR'],action='reject',score=15),'Phishing',manual)
        self.assertTrue(all(call.args==(self.raw,) for call in ph.classify.call_args_list))

    def test_plan_and_protection(self):
        for apply, flags, acct, current in [(False,'',self.account,True),(True,r'\Deleted',self.account,True),
                (True,'','another@example.org',True),(True,'',self.account,False)]:
            with patch.object(rv,'fetch',side_effect=[[dict(self.item,flags=flags)],[]]), \
                 patch.object(rv,'as_vmail',return_value=b'["high_80"]'),patch.object(rv.subprocess,'run') as move:
                rv.apply_batch(self.batch,[acct],apply)
                move.assert_not_called()

    def test_move(self):
        for folder in ['INBOX','Indesejados','Spam']:
            self.c['folder'] = folder
            with patch.object(rv,'fetch',side_effect=[[self.item],[self.item],[],[],[self.item]]), \
                 patch.object(rv,'as_vmail',side_effect=[b'["high_95"]',b'["verified"]',b'']) as worker,patch.object(rv.subprocess,'run') as move:
                rv.apply_batch(self.batch,[self.account],True)
                self.assertEqual(move.call_args.args[0],['doveadm','move','-u',self.account,'Phishing',
                    'mailbox',folder,'mailbox-guid','guid','uid','11','not','deleted'])
                self.assertEqual(worker.call_args.args[0],'hybrid-record')

    def test_audit(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(rv,'BASE',Path(tmp)):
            with closing(sqlite3.connect(Path(tmp)/'movement.sqlite3')) as db, db:
                db.execute('create table message_policy(account,message_digest,manual_lock,last_actor,last_folder,evidence_digest,updated_at,primary key(account,message_digest))')
                db.execute('create table movement_history(account,message_digest,actor,source_folder,destination_folder,reason,created_at)')
                rv.record_move(self.account,self.c,85,11)
                self.assertEqual(db.execute('select last_actor,manual_lock,last_folder from message_policy').fetchone(),('system',0,'Phishing'))
                self.assertEqual(db.execute('select source_folder,reason from movement_history').fetchone(),('Spam','hybrid_phishing:run=11:score=85'))

if __name__=='__main__':
    unittest.main()
