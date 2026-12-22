"""Scheduled reclassification of messages already in Spam or Phishing."""

import http.client,json,os,sys,subprocess,pathlib,collections,time,sqlite3,hashlib,re,runpy

# This file is mounted from the MailClassification plugin. The shared model
# and classifier helpers remain in Dovecot's learning directory.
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
                    ph.classify(raw,'correct')
                return 'clean'
    if (folder=='Phishing' and ph.reportable(raw) and
        (manual or symbols & {'FUZZY_DENIED','PYZOR','DBL_SPAM','R_DKIM_REJECT','R_SPF_FAIL'})):
        ph.classify(raw,'reported')
    if ph.classify(raw):
        return 'local'
    if action in ('add header','rewrite subject','reject','discard'):
        if folder=='Phishing' and (manual or not symbols & {'DBL_SPAM','DBL_ABUSE_SPAM','BAYES_SPAM','FUZZY_DENIED','PYZOR','RAZOR'}):
            return 'uncertain'
        return 'spam'
    return 'uncertain'

def inspect(item):
    account,folder,storage=item
    local,domain=account.split('@')
    root=pathlib.Path('/var/mail/vhosts')/domain/local/'Maildir'/('.'+folder)
    for sub in ('cur','new'):
        for path in (root/sub).glob('*'):
            if path.name.split(':')[0]!=storage: continue
            with path.open('rb') as f: raw=f.read(ph.LIMIT+1)
            if len(raw)>ph.LIMIT: return 'large'
            digest=hashlib.sha384(raw.replace(b'\r\n',b'\n')).hexdigest()
            with sqlite3.connect(BASE/'review.sqlite3',timeout=5) as db:
                row=db.execute('select result from scans where id=? and t>?',(digest,time.time()-21600)).fetchone()
                if row: result=json.loads(row[0])
                else:
                    d=scan(raw)
                    result=dict(action=d['action'],symbols=list(d['symbols']),score=d['score'],is_skipped=d.get('is_skipped'))
                    db.execute('insert or replace into scans values(?,?,?)',(digest,time.time(),json.dumps(result)))
            with sqlite3.connect(BASE/'movement.sqlite3') as db:
                manual=db.execute('select 1 from message_policy where account=? and message_digest=? and last_folder=? and manual_lock=1',(account,digest,folder)).fetchone()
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
    if sys.argv[1]=='worker': worker()
    else: review(sys.stdin.read().splitlines(),sys.argv[1]=='apply')
