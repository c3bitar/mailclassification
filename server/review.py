"""Dovecot review of visible mail and separate, one-way Hide reclassification."""

import fcntl
from contextlib import closing

import http.client,json,os,sys,subprocess,pathlib,collections,time,sqlite3,hashlib,re,runpy

# Autodeploy publishes this file to Dovecot. Shared model and classifier
# helpers remain in Dovecot's learning directory.
sys.path.insert(0, "/etc/dovecot/learning")

import phishing as ph
eligible=runpy.run_path('/etc/dovecot/learning/unwanted-classifier.py')['eligible']
def scan(raw):
    c=http.client.HTTPConnection('mail-rspamd-lab',11333,timeout=60)
    try:
        c.request('POST','/checkv2',raw.replace(b'\r\n',b'\n').replace(b'\n',b'\r\n'),{'Flags':'no_log,no_stat','Content-Type':'message/rfc822'})
        r=c.getresponse()
        if r.status!=200: raise RuntimeError(r.status)
        return json.loads(r.read())
    finally: c.close()
import socket,struct,concurrent.futures
BASE=pathlib.Path(ph.DB).parent
def clean_av(raw):
    with socket.create_connection(('10.239.251.4',3310),10) as s:
        s.sendall(b'zINSTREAM\0'+struct.pack('!I',len(raw))+raw+b'\0'*4)
        return s.recv(128)==b'stream: OK\0'

dns=runpy.run_path('/etc/dovecot/learning/dnssec-message.py')
def evaluate(raw,result,folder,manual):

    symbols=set(result['symbols'])
    action=result['action']
    if not symbols or any(i.startswith('CLAM_VIRUS') for i in symbols):
        return 'incomplete'
    if symbols & ph.EXTERNAL:
        ph.classify(raw,'confirmed')
        return 'external'
    if symbols & ph.LOCAL:
        ph.classify(raw,'suspect')
        return 'local'
    if (action=='no action' and result['score']<=0 and
        not any(i.endswith(('_NA_DNS','_ERROR')) or 'PHISH' in i or 'SPAM_FLAG' in i for i in symbols)
        and 'R_DKIM_ALIGNED' in symbols and 'DMARC_POLICY_ALLOW' in symbols
        and eligible(symbols,signature_verified='R_DKIM_ALLOW' in symbols,
                     external_verified='R_DKIM_ALIGNED' in symbols,scan_complete=not result.get('is_skipped'),
                     antivirus_complete=clean_av(raw),action=action)):
        domain=dns['sender_domain'](raw)
        if domain and dns['module']['verify'](domain)['reason'] in ('authenticated_soa','dnssec_not_proven'):
            key,local=ph.features(raw)
            if not local:
                if key:
                    with sqlite3.connect(ph.DB) as db:
                        if db.execute("select 1 from model where k=? and label='confirmed' and expires>?",(key,time.time())).fetchone():
                            return 'local'
                return 'clean'
    # Location and manual moves must never train the shared phishing model.
    if ph.classify(raw):
        return 'local'
    if action in ('add header','rewrite subject','reject','discard'):
        if folder=='Phishing' and (manual or not symbols & {'DBL_SPAM','DBL_ABUSE_SPAM','BAYES_SPAM','FUZZY_DENIED','PYZOR','RAZOR'}):
            return 'uncertain'
        return 'spam'
    return 'uncertain'


def identity(value):
    return hashlib.sha256(value.encode()).hexdigest()


# Spam.Hide can only be promoted to Phishing.Hide. Never downgrade phishing.
SPAM_SOURCES = ('Trash.Hide', 'Indesejados.Hide')
HIDE_SOURCES = (*SPAM_SOURCES, 'Spam.Hide')
VISIBLE_SOURCES = ('INBOX', 'Spam', 'Indesejados')
# Keep in sync with MailClassificationExternalVerifier::SPAM.
EXTERNAL_SPAM = frozenset("""
    DBL_SPAM DBL_ABUSE_SPAM DBL_ABUSE URIBL_SBL URIBL_SBL_CSS
    RBL_SPAMHAUS_SBL RBL_SPAMHAUS_CSS SPAMHAUS_SBL SPAMHAUS_CSS
    FUZZY_DENIED FUZZY_FORBIDDEN PYZOR RAZOR RSPAMD_EMAILBL
    MSBL_EBL URIBL_BLACK RBL_MAILSPIKE_WORST RBL_MAILSPIKE_VERYBAD
""".split())
FEED_ERROR = re.compile(
    r'^(?:PHISHED|PHISHING|DBL|SURBL|URIBL|SPAMHAUS|RBL_SPAMHAUS|FUZZY|PYZOR|RAZOR)_'
    r'.*(?:BLOCKED|PROHIBIT|DNSFAIL|NA_DNS|ERROR|TIMEOUT|FAIL)(?:_|$)')


def hybrid_check(raw, candidate):
    if hashlib.sha384(raw.replace(b'\r\n', b'\n')).hexdigest() != candidate['digest']:
        return 'changed'
    hidden = candidate['folder'] in HIDE_SOURCES
    prior = None
    key, _ = ph.features(raw) if len(raw) <= ph.LIMIT else (None, False)
    if key:
        with closing(sqlite3.connect('file:'+str(ph.DB)+'?mode=ro', uri=True)) as db:
            row = db.execute('SELECT label FROM model WHERE k=? AND expires>?',
                             (key, time.time())).fetchone()
            prior = row[0] if row else None
    if prior == 'correct' and not hidden:
        return 'corrected'
    fresh = scan(raw)
    symbols = set(fresh.get('symbols') or ())
    if (not symbols or fresh.get('is_skipped') is not False or fresh.get('error')
            or not isinstance(fresh.get('action'), str)
            or any(s.startswith(('CLAM_VIRUS', 'CLAMAV_VIRUS')) for s in symbols)):
        return 'incomplete'
    score = (candidate['base'] + 10 * ('PYZOR' in symbols)
             + 10 * ('FUZZY_DENIED' in symbols) + 20 * bool(symbols & ph.LOCAL))
    if symbols & ph.EXTERNAL:
        result = 'external_phishing'
    elif hidden and (prior in ('confirmed', 'reported') or candidate.get('reviewed_phishing')):
        result = 'reviewed_phishing'
    elif score >= 80 and prior != 'correct':
        result = 'high_' + str(min(score, 100))
    elif not hidden:
        return 'below_threshold'
    elif any(FEED_ERROR.match(s) for s in symbols):
        return 'incomplete'
    elif candidate['folder'] in SPAM_SOURCES and symbols & EXTERNAL_SPAM:
        result = 'external_spam'
    else:
        return 'keep'
    return result if clean_av(raw) else 'av_hold'


def destination(source, result):
    phishing = result in ('external_phishing', 'reviewed_phishing') or re.fullmatch(
        r'high_(?:[89][0-9]|100)',result)
    if source in HIDE_SOURCES:
        if phishing:
            return 'Phishing.Hide'
        if source in SPAM_SOURCES and result == 'external_spam':
            return 'Spam.Hide'
    elif source in VISIBLE_SOURCES and phishing:
        return 'Phishing'
    return None


def validate_batch(batch):
    if (type(batch['at']) is not int or not -30 <= time.time() - batch['at'] <= 660
            or type(batch['run']) is not int or batch['run'] < 1):
        raise ValueError('expired or invalid batch')
    for c in batch['proposals']:
        low = 0 if c['folder'] in HIDE_SOURCES else 60
        if (c['folder'] not in VISIBLE_SOURCES + HIDE_SOURCES
                or type(c.get('reviewed_phishing', False)) is not bool
                or type(c['score']) is not int or not low <= c['score'] <= 100
                or type(c['base']) is not int or not -10 <= c['base'] <= 220
                or min(100, c['base']) > c['score']
                or not re.fullmatch('[a-f0-9]{64}', c['account'])
                or not re.fullmatch('[a-f0-9]{64}', c['storage'])
                or not re.fullmatch('[a-f0-9]{96}', c['digest'])):
            raise ValueError('invalid proposal')


def record_move(account, candidate, result, run):
    # The ordinary IMAPSieve handler is not run by doveadm. Record provenance
    # separately from human feedback, without modifying any training labels.
    now = int(time.time())
    k, source = candidate['digest'], candidate['folder']
    target = destination(source, result)
    if not target:
        raise ValueError('unknown route')
    reason = f'hybrid:{result}:run={run}'
    with closing(sqlite3.connect(BASE/'movement.sqlite3', timeout=10)) as db, db:
        db.execute("""INSERT INTO movement_history
            (account,message_digest,actor,source_folder,destination_folder,reason,created_at)
            VALUES (?,?,'system',?,?,?,?)""", (account,k,source,target,reason,now))
        if source in HIDE_SOURCES:
            # Keep the policy of any visible copy with the same digest intact.
            return
        db.execute("""INSERT INTO message_policy
            (account,message_digest,manual_lock,last_actor,last_folder,evidence_digest,updated_at)
            VALUES (?,?,0,'system','Phishing',?,?)
            ON CONFLICT(account,message_digest) DO UPDATE SET
            last_actor='system',last_folder='Phishing',evidence_digest=excluded.evidence_digest,
            updated_at=excluded.updated_at WHERE message_policy.updated_at<=excluded.updated_at""",
            (account,k,identity(reason),now))


def fetch(account, folder, uid=None):
    params = ['all'] if uid is None else ['uid', uid]
    return json.loads(subprocess.check_output([
        'doveadm','-f','json','fetch','-u',account,'uid mailbox-guid storageid flags',
        'mailbox',folder,*params],timeout=30))


def as_vmail(mode, data):
    proc = subprocess.run(['/usr/bin/python3','-B',__file__,mode], user=5000, group=5000,
                          extra_groups=[],input=json.dumps(data).encode(),
                          stdout=subprocess.PIPE,check=True)
    return proc.stdout


def apply_batch(batch, accounts, apply, hide_only=False):
    validate_batch(batch)
    if not accounts or any(not re.fullmatch(r'[\w.+-]+@[\w.-]+', a)
                           or any(x in ('.','..') for x in a.split('@')) for a in accounts):
        raise ValueError('invalid mailbox list')
    active = {identity(a.lower()): a for a in accounts}
    proposals = [c for c in batch['proposals'] if not hide_only or c['folder'] in HIDE_SOURCES]
    counts = collections.Counter(proposals=len(proposals))
    sources = {}
    jobs = []
    for c in proposals:
        account, folder = active.get(c['account']), c['folder']
        if not account:
            counts['inactive'] += 1
            continue
        if (account,folder) not in sources:
            sources[account,folder] = {identity(row['storageid']):row for row in fetch(account,folder)}
        item = sources[account,folder].pop(c['storage'],None)
        if not item or r'\Deleted' in item['flags'].split():
            counts['unavailable'] += 1
            continue
        jobs.append((account,folder,item,c))
    if jobs:
        checks = json.loads(as_vmail('hybrid-check', [
            (a,f,m['storageid'],c) for a,f,m,c in jobs]))
        # Finish all phishing decisions before applying any spam moves.
        ranked = sorted(zip(jobs,checks,strict=True), key=lambda pair: pair[1]=='external_spam')
        for (a,f,m,c),result in ranked:
            target = destination(f, result)
            if not target:
                counts[f+'_'+result] += 1
                continue
            route = f+'_to_'+target
            if not apply:
                counts['planned_'+route] += 1
                continue
            if time.time()-batch['at'] > 660 or fetch(a,f,m['uid']) != [m]:
                counts['changed'] += 1
                continue
            if not json.loads(subprocess.check_output(
                    ['doveadm','-f','json','mailbox','list','-u',a,target],timeout=15)):
                counts[f+'_missing_destination'] += 1
                continue
            before = {x['uid'] for x in fetch(a,target)}
            subprocess.run(['doveadm','move','-u',a,target,'mailbox',f,
                            'mailbox-guid',m['mailbox-guid'],'uid',m['uid'],'not','deleted'],
                           check=True,timeout=40)
            if fetch(a,f,m['uid']):
                counts['changed'] += 1
                continue
            added = [x for x in fetch(a,target) if x['uid'] not in before]
            verified = json.loads(as_vmail('hybrid-check', [
                (a,target,x['storageid'],{'verify':c['digest']}) for x in added]))
            if 'verified' not in verified:
                raise RuntimeError('destination verification failed')
            as_vmail('hybrid-record',[a,c,result,batch['run']])
            counts['moved_'+route] += 1
    print(json.dumps(dict(hybrid='apply' if apply else 'plan',run=batch['run'],counts=counts)))
    if any('_error-' in k or k.endswith('_missing_destination') for k in counts):
        raise RuntimeError('verification failed')


def inspect(item):
    account,folder,storage,*extra=item
    local,domain=account.split('@')
    root=pathlib.Path('/var/mail/vhosts')/domain/local/'Maildir'
    if folder != 'INBOX':
        root = root/('.'+folder)
    for sub in ('cur','new'):
        for path in (root/sub).glob('*'):
            if path.name.split(':')[0]!=storage: continue
            if path.is_symlink() or not path.is_file(): continue
            limit = 16*1024*1024 if extra else ph.LIMIT
            with path.open('rb') as f: raw=f.read(limit+1)
            if len(raw)>limit: return 'large'
            if extra and 'verify' in extra[0]:
                actual = hashlib.sha384(raw.replace(b'\r\n', b'\n')).hexdigest()
                return 'verified' if actual == extra[0]['verify'] else 'unrelated'
            if extra:
                return hybrid_check(raw, extra[0])
            digest=hashlib.sha384(raw.replace(b'\r\n',b'\n')).hexdigest()
            with sqlite3.connect(BASE/'review.sqlite3',timeout=5) as db:
                row=db.execute('select result from scans where id=? and t>?',(digest,time.time()-21600)).fetchone()
                if row: result=json.loads(row[0])
                else:
                    d=scan(raw)
                    result=dict(action=d['action'],symbols=list(d['symbols']),score=d['score'],is_skipped=d.get('is_skipped'))
                    db.execute('insert or replace into scans values(?,?,?)',(digest,time.time(),json.dumps(result)))
            with sqlite3.connect(BASE/'movement.sqlite3') as db:
                policy=db.execute('select manual_lock,last_actor from message_policy where account=? and message_digest=? and last_folder=?',(account,digest,folder)).fetchone()
                if folder=='Phishing' and policy and policy[1]=='system':
                    return 'hybrid'
                manual=policy and policy[0]
            return evaluate(raw,result,folder,manual)
    return 'gone'

def safe(item):
    try: return inspect(item)
    except Exception as e: return 'error-'+type(e).__name__

def worker():
    os.umask(0o077)
    with sqlite3.connect(ph.DB) as db:
        db.execute('create table if not exists model(k text primary key,label text,expires integer)')
        db.execute('delete from model where expires<=?',(time.time(),))
    with sqlite3.connect(BASE/'review.sqlite3') as db:
        db.execute('create table if not exists scans(id text primary key,t real,result text)')
        db.execute('delete from scans where t<?',(time.time()-86400,))
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        print(json.dumps(list(pool.map(safe,json.load(sys.stdin)))))

def review(accounts,apply):
    if not accounts: raise RuntimeError("empty account list")
    rows=[]
    for user in accounts:
        if not re.fullmatch(r'[\w.+-]+@[\w.-]+',user): raise ValueError('account')
        for folder in ('Spam','Phishing'):
            data=subprocess.check_output(['doveadm','-f','json','fetch','-u',user,'uid mailbox-guid storageid','mailbox',folder,'all'])
            for m in json.loads(data):
                rows.append((user,folder,m))
    payload=[[u,f,m['storageid']] for u,f,m in rows]
    proc=subprocess.run(['/usr/bin/python3','-B',__file__,'worker'],user=5000,group=5000,extra_groups=[],input=json.dumps(payload).encode(),stdout=subprocess.PIPE,check=True)
    results=json.loads(proc.stdout)
    counts=collections.Counter()
    for (user,folder,m),label in zip(rows,results,strict=True):
        counts[folder+'_'+label]+=1
        dest={'clean':'Indesejados','external':'Phishing','local':'Phishing','spam':'Spam'}.get(label)
        if not dest or dest==folder: continue
        if apply:
            subprocess.run(['doveadm','move','-u',user,dest,'mailbox',folder,'mailbox-guid',m['mailbox-guid'],'uid',m['uid']],check=True)
        counts[('move_' if apply else 'plan_')+dest]+=1
    print(len(accounts),len(rows),dict(counts))
    if any('_error-' in k for k in counts): sys.exit(1)

if __name__=='__main__':
    mode = sys.argv[1]
    if mode == 'worker':
        worker()
    elif mode == 'hybrid-check':
        with concurrent.futures.ThreadPoolExecutor(3) as pool:
            print(json.dumps(list(pool.map(safe, json.load(sys.stdin)))))
    elif mode == 'hybrid-record':
        record_move(*json.load(sys.stdin))
    else:
        with open('/run/mailclassification-review.lock', 'a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if mode in ('hybrid-apply','hybrid-plan','hybrid-apply-hide'):
                batch = json.loads(sys.stdin.readline(8*1024*1024))
                apply_batch(batch,sys.stdin.read().splitlines(),mode!='hybrid-plan',
                            hide_only=mode=='hybrid-apply-hide')
            elif mode in ('apply','plan','dry-run','check'):
                review(sys.stdin.read().splitlines(),mode=='apply')
            else:
                raise SystemExit('invalid mode')
