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
ph = Mock(LIMIT=2097152,DB='/unused/phishing.sqlite3',EXTERNAL={'DBL_PHISH'},LOCAL={'PHISHING'})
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
        for key,value in [('folder','Spam.Hide.Extra'),('folder','Phishing'),('folder','Trash'),
                          ('folder','Phishing.Hide'),('account','other'),('storage','bad'),('score',59),
                          ('base',120)]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                rv.validate_batch(dict(self.batch,proposals=[dict(self.c,**{key:value})]))
        with self.assertRaises(ValueError):
            rv.validate_batch(dict(self.batch,at=1))

    def test_scanner(self):
        with patch.object(rv,'scan') as scan, patch.object(rv,'clean_av',return_value=True) as av:
            scan.return_value = dict(action='reject',symbols=['PYZOR'],is_skipped=False)
            for base,result in [(70,'high_80'),(69,'below_threshold')]:
                self.assertEqual(rv.hybrid_check(self.raw,dict(self.c,base=base)),result)
            av.return_value = False
            self.assertEqual(rv.hybrid_check(self.raw,self.c),'av_hold')
            av.return_value = True
            for symbols in [[],['CLAM_VIRUS'],['CLAMAV_VIRUS','PYZOR']]:
                scan.return_value = dict(action='reject',symbols=symbols,is_skipped=False)
                self.assertEqual(rv.hybrid_check(self.raw,self.c),'incomplete')
            scan.return_value = dict(action='reject',symbols=['PYZOR'],is_skipped=True)
            self.assertEqual(rv.hybrid_check(self.raw,self.c),'incomplete')
            self.assertEqual(rv.hybrid_check(b'different',self.c),'changed')
            ph.classify.assert_not_called()

    def test_hidden_priority(self):
        for folder in ('Trash.Hide','Indesejados.Hide'):
            c = dict(self.c, folder=folder, base=0,score=0)
            rv.validate_batch(dict(self.batch, proposals=[c]))
            with patch.object(rv,'scan') as scanner, patch.object(rv,'clean_av',return_value=True):
                for sym,score,expected in [
                    (['DBL_PHISH','PYZOR'],0,'Phishing.Hide'),
                    (['DBL_PHISH','PYZOR_FAIL'],0,'Phishing.Hide'),
                    (['PHISHING','DBL_SPAM'],65,'Phishing.Hide'),
                    (['FUZZY_DENIED'],70,'Phishing.Hide'),
                    (['PYZOR'],0,'Spam.Hide'),
                    (['DBL_SPAM'],0,'Spam.Hide'),
                    (['PYZOR','PHISHED_OPENPHISH_TIMEOUT'],0,None),
                    (['BAYES_SPAM','R_DKIM_ALLOW'],0,None),
                    (['PHISHING'],0,None),
                ]:
                    with self.subTest(folder=folder,sym=sym,score=score):
                        scanner.return_value = dict(symbols=sym,action='reject',is_skipped=False)
                        result = rv.hybrid_check(self.raw,dict(c,base=score))
                        self.assertEqual(rv.destination(folder,result),expected)
                scanner.return_value = dict(symbols=['PYZOR'],action='reject',is_skipped=False)
                res = rv.hybrid_check(self.raw,dict(c,reviewed_phishing=True))
                self.assertEqual(rv.destination(folder,res),'Phishing.Hide')
        ph.classify.assert_not_called()

    def test_spam_hide_only_moves_for_phishing(self):
        c = dict(self.c,folder='Spam.Hide',base=0,score=0)
        rv.validate_batch(dict(self.batch,proposals=[c]))
        with patch.object(rv,'scan') as scan, patch.object(rv,'clean_av',return_value=True):
            scan.return_value = dict(symbols=['PYZOR'],action='reject',is_skipped=False)
            self.assertEqual(rv.hybrid_check(self.raw,c),'keep')
            self.assertIsNone(rv.destination('Spam.Hide','external_spam'))
            for reason in ('external_phishing','reviewed_phishing','high_80'):
                self.assertEqual(rv.destination('Spam.Hide',reason),'Phishing.Hide')
            scan.return_value['symbols'].append('DBL_PHISH')
            self.assertEqual(rv.hybrid_check(self.raw,c),'external_phishing')

    def test_hide_only_application(self):
        c = dict(self.c,folder='Spam.Hide')
        batch = dict(self.batch,proposals=[self.c,c])
        with patch.object(rv,'fetch',side_effect=[[self.item],[self.item],[],[],[self.item]]), \
             patch.object(rv.subprocess,'check_output',return_value=b'[{"mailbox":"Phishing.Hide"}]'), \
             patch.object(rv,'as_vmail',side_effect=[b'["reviewed_phishing"]',b'["verified"]',b'']), \
             patch.object(rv.subprocess,'run') as move:
            rv.apply_batch(batch,[self.account],True,hide_only=True)
            self.assertEqual(move.call_count,1)
            self.assertEqual(move.call_args.args[0][4:7],['Phishing.Hide','mailbox','Spam.Hide'])

    def test_isolation(self):
        for folder in ('Phishing.Hide','Trash','Other','Phishing'):
            for result in ('external_spam','external_phishing','high_95'):
                self.assertIsNone(rv.destination(folder,result))
        for folder in rv.VISIBLE_SOURCES:
            self.assertIsNone(rv.destination(folder,'external_spam'))
        for folder in rv.HIDE_SOURCES:
            self.assertIsNone(rv.destination(folder,'high_79'))
            self.assertIsNone(rv.destination(folder,'error-OSError'))

    def test_hide_application_order(self):
        candidates = [dict(self.c,folder=f) for f in rv.SPAM_SOURCES]
        moves = []
        def fetch(a,folder,uid=None):
            if folder in rv.SPAM_SOURCES:
                return [] if folder in moves else [self.item]
            return [self.item] if len(moves) == (1 if folder=='Phishing.Hide' else 2) else []
        def moved(cmd, **kwargs):
            self.assertEqual(cmd[4],['Phishing.Hide','Spam.Hide'][len(moves)])
            moves.append(cmd[6])
        with patch.object(rv,'fetch',side_effect=fetch), \
             patch.object(rv.subprocess,'check_output',return_value=b'[{"mailbox":"ok"}]'), \
             patch.object(rv,'as_vmail',side_effect=[b'["external_spam","external_phishing"]',
                b'["verified"]',b'',b'["verified"]',b'']),patch.object(rv.subprocess,'run',side_effect=moved):
            rv.apply_batch(dict(self.batch,proposals=candidates),[self.account],True)
        self.assertEqual(moves,['Indesejados.Hide','Trash.Hide'])

    def test_same_external_spam_list_as_webmail(self):
        import re
        php=(SERVER.parent/'external_verifier.php').read_text()
        block=php.split('private const SPAM = [')[1].split('];')[0]
        self.assertEqual(rv.EXTERNAL_SPAM, set(re.findall("'([A-Z0-9_]+)'",block)))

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
            with patch.object(rv.subprocess,'check_output',return_value=b'[{"mailbox":"Phishing"}]'), \
                 patch.object(rv,'fetch',side_effect=[[self.item],[self.item],[],[],[self.item]]), \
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
                rv.record_move(self.account,self.c,'high_85',11)
                self.assertEqual(db.execute('select last_actor,manual_lock,last_folder from message_policy').fetchone(),('system',0,'Phishing'))
                self.assertEqual(db.execute('select source_folder,reason from movement_history').fetchone(),('Spam','hybrid:high_85:run=11'))

                rv.record_move(self.account,dict(self.c,folder='Trash.Hide'),'external_spam',12)
                self.assertEqual(db.execute('select last_folder from message_policy').fetchone(),('Phishing',))
                self.assertEqual(db.execute("select destination_folder from movement_history where source_folder='Trash.Hide'").fetchone(), ('Spam.Hide',))

if __name__=='__main__':
    unittest.main()
