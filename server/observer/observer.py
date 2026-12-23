"""Local-only MailClassification observer. All mail and production models are read-only."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import time
from collections import Counter
from contextlib import closing

from features import parse, signed_auth, enrich
from model import Classifier, unique, validate, label, campaigns

MAIL = Path("/mail")
STATE = Path("/data/observer.sqlite3")
FOLDERS = ("Phishing.Hide", "Spam.Hide", "Indesejados.Hide", "INBOX",
           "Spam", "Phishing", "Indesejados", "Trash.Hide")
MAX_MESSAGE = 16 * 1024 * 1024
VERSION = Path("/app/REVISION")
SPAM_SOURCES = ("Trash.Hide", "Indesejados.Hide")
HIDE_SOURCES = (*SPAM_SOURCES, "Spam.Hide")
LABELS = ("legitimate", "phishing", "spam", "unwanted", "withdraw")


def initialize(db):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS media(k TEXT PRIMARY KEY,signals TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY,t INTEGER,result TEXT);
    CREATE TABLE IF NOT EXISTS excluded(digest TEXT PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS feedback(id INTEGER PRIMARY KEY, at INTEGER, account TEXT,
      digest TEXT, label TEXT);
    CREATE INDEX IF NOT EXISTS feedback_lookup ON feedback(account,digest,id);
    CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, at INTEGER, version TEXT, metrics TEXT);
    CREATE TABLE IF NOT EXISTS observations(id INTEGER PRIMARY KEY,run INTEGER,account TEXT,
      digest TEXT,folder TEXT,level TEXT,score INTEGER,details TEXT);
    CREATE INDEX IF NOT EXISTS recent ON observations(account,digest,id);
    CREATE TABLE IF NOT EXISTS contacts(account TEXT,sender TEXT,digest TEXT,arrived INTEGER, identity TEXT,
      PRIMARY KEY(account,sender,digest));
    """)


def hash_id(data):
    return hashlib.sha256(data.encode()).hexdigest()


def digest(data):
    return hashlib.sha384(data.replace(b"\r\n", b"\n")).hexdigest()


def evidence(databases, k, now):
    entries = [db.execute("SELECT t,result FROM scans WHERE id=? AND t BETWEEN ? AND ?",
                          (k, now - 21600, now + 60)).fetchone() for db in databases]
    for _, payload in sorted(filter(None, entries), reverse=True):
        try:
            rec = json.loads(payload)
            if rec.get("is_skipped") is False and isinstance(rec.get("symbols"), list):
                return rec["symbols"]
        except (ValueError, TypeError, AttributeError):
            continue
    return []


def records():
    for user in sorted(MAIL.glob("*/*/Maildir")):
        if user.resolve() != user:
            continue
        account = user.parent.name + "@" + user.parent.parent.name
        for folder in FOLDERS:
            base = user if folder == "INBOX" else user / ("." + folder)
            for loc in ("cur", "new"):
                directory = base / loc
                if not directory.is_dir() or directory.resolve() != directory:
                    continue
                for path in sorted(directory.iterdir()):
                    if path.name.startswith(".") or path.is_symlink() or not path.is_file():
                        continue
                    yield account, folder, path


def feedback(db, target):
    who, key, value = target["account"], target["digest"], target["feedback"]
    if value not in LABELS:
        raise ValueError("invalid label")
    if db.execute("SELECT 1 FROM excluded WHERE digest=?", (key,)).fetchone():
        raise ValueError("reserved sample")
    db.execute("INSERT INTO feedback(at,account,digest,label) VALUES (?,?,?,?)",
               (int(time.time()), who, key, value))


def history(db, x):
    sender = hash_id(x.sender)
    previous, other = db.execute("""
      SELECT count(DISTINCT CASE WHEN sender=? THEN digest END),
             count(DISTINCT CASE WHEN sender<>? AND identity=? THEN digest END)
      FROM contacts WHERE account=? AND arrived BETWEEN ? AND ? AND digest<>?""",
        (sender, sender, hash_id(x.identity), x.account, x.received - 180 * 86400, x.received - 1, x.key)).fetchone()
    return {"previous": previous, "different_sender": bool(x.identity) and previous == 0 and other >= 3}


def collect(db, legacy, reviews, target, now, schedule=False):
    import phishing
    counters = Counter()
    rows = []
    held = {k for k, in db.execute("SELECT digest FROM excluded")}
    deadline = time.monotonic() + 360
    corrections = {(a, k): v for a, k, v in
                   db.execute("SELECT account,digest,label FROM feedback ORDER BY id")}
    found = False
    for account, folder, path in records():
        counters[folder] += 1
        who = hash_id(account.lower())
        try:
            info = path.stat()
            if info.st_size > MAX_MESSAGE:
                counters["too_large"] += 1
                continue
            with path.open("rb") as stream:
                data = stream.read(MAX_MESSAGE + 1)
            if len(data) != info.st_size:
                counters["changed"] += 1
                continue
            k = digest(data)
            case = (who == target.get("account") and k == target.get("digest")
                    and folder == target.get("folder"))
            if case:
                found = True
            correction = corrections.get((who, k))
            if correction == "withdraw":
                correction = None
            if folder == "Trash.Hide" and not correction and not case:
                counters["pending"] += 1
                if not schedule:
                    continue
            auth = signed_auth(data, account)
            symbols = evidence([reviews, db], k, now)
            if case and target.get("fresh"):
                symbols = target["symbols"]
                db.execute("INSERT OR REPLACE INTO scans VALUES (?,?,?)", (k, now,
                           json.dumps(dict(is_skipped=False, symbols=symbols))))
            item = parse(data, k, who, folder, int(info.st_mtime), auth, symbols)
            item.storage_hash = hash_id(path.name.split(":2,")[0])
            if not auth:
                item.issues.add("no_signed_auth")
            if not symbols:
                item.issues.add("no_recent_scan")
            if any(s.endswith(("_FAIL", "_ERROR","_TIMEOUT")) for s in symbols):
                item.issues.add("scanner_incomplete")
            if k not in held:
                saved = None
                if folder.endswith(".Hide") and len(data) <= phishing.LIMIT:
                    key, _ = phishing.features(data)
                    saved = legacy.execute("SELECT label FROM model WHERE k=? AND expires>?",
                                           (key, now)).fetchone()
                label(item, saved[0] if saved else None, correction)
                if item.sender and item.aligned and (correction == "legitimate" or
                        (folder == "INBOX" and not correction and not item.flags & {
                            "brand_mismatch", "link_mismatch", "freemail_reply", "password_form"})):
                    db.execute("INSERT OR IGNORE INTO contacts VALUES(?,?,?,?,?)",
                               (who, hash_id(item.sender), k, item.received, hash_id(item.identity)))
            if case:
                item.flags.add("selected")
            enrich(item, db, lambda: time.monotonic() < deadline or case)
            rows.append(item)
        except (OSError, ValueError, AttributeError, TypeError, UnicodeError, RecursionError) as err:
            counters["error_" + type(err).__name__] += 1
    if target and not found:
        raise RuntimeError("selected message was not found")
    return rows, counters, held


def proposal(item, result, held):
    # Transient, one cycle only. Never replay observations from the database.
    if item.key in held or not item.storage_hash:
        return None
    if item.folder in HIDE_SOURCES:
        if item.origin == "review" and item.label in ("legitimate", "unwanted"):
            return None
    elif (item.folder not in ("INBOX", "Spam", "Indesejados") or item.label
          or result["score"] < (60 if "no_recent_scan" in item.issues else 80)):
        return None
    # If the fresh scanner loses a signal, its points no longer count.
    scanner = {"pyzor", "fuzzy_denied", "rspamd_local_phishing"}
    base = sum(v for k, v in result["reasons"].items() if k not in scanner)
    return dict(account=item.account, folder=item.folder, digest=item.key,
                storage=item.storage_hash, score=result["score"], base=base)


def run(db, legacy, reviews, target, schedule=False):
    if schedule and target:
        raise ValueError("scheduled run cannot have a target")
    proposals = []
    now = int(time.time())
    initialize(db)
    if target.get("reserve"):
        db.execute("INSERT OR IGNORE INTO excluded VALUES(?)", (target["digest"],))
    if target.get("feedback"):
        feedback(db, target)
    rows, stats, held = collect(db, legacy, reviews, target, now, schedule)
    held_groups = {x.group for x in rows if x.key in held or
                   (not target.get("feedback") and "selected" in x.flags)}
    samples, conflicts = unique([x for x in rows if x.group not in held_groups])
    holdout = [x for x in rows if x.group in held_groups and len(x.text) >= 30]
    if samples and holdout:
        groups = campaigns(samples + holdout)
        blocked = set(groups[len(samples):])
        samples = [x for i, x in enumerate(samples) if groups[i] not in blocked]
    metrics = validate(samples)
    classifier = Classifier(samples)
    # Keep the existing classifier for Trash/Indesejados. Spam.Hide must
    # not use the weak spam labels inferred from that same folder.
    if schedule:
        hide_classifier = Classifier([x for x in samples if x.folder not in SPAM_SOURCES])
        spam_classifier = Classifier([x for x in samples if x.folder != "Spam.Hide"])
    metrics.update({"training_examples": len(samples), "conflicts": conflicts,
                    "reserved": len(held), "folders": dict(stats),
                    "training_sources": dict(Counter(x.origin for x in samples))})
    version = VERSION.read_text().strip() if VERSION.exists() else "test"
    run_id = db.execute("INSERT INTO runs(at,version) VALUES (?,?)", (now, version)).lastrowid
    totals, issues, reference = Counter(), Counter(), Counter()
    selected = None
    for x in rows:
        issues.update(x.issues)
        chosen = "selected" in x.flags
        x.flags.discard("selected")
        if schedule and x.folder in HIDE_SOURCES:
            reviewer = spam_classifier if x.folder == "Spam.Hide" else hide_classifier
            candidate = proposal(x, reviewer.assess(x, history(db, x)), held)
            if candidate:
                candidate["reviewed_phishing"] = x.origin == "review" and x.label == "phishing"
                proposals.append(candidate)
            continue
        if not chosen and (x.label or x.folder.endswith(".Hide")):
            continue
        result = classifier.assess(x, history(db, x))
        if schedule:
            candidate = proposal(x, result, held)
            if candidate:
                proposals.append(candidate)
        if x.folder == "INBOX" and x.aligned and x.group not in held_groups:
            # Authentication is useful as a control, not a manual verdict.
            reference[result["level"]] += 1
        if chosen:
            selected = dict(result, folder=x.folder, held_out=x.group in held_groups,
                            external_spam=sorted(x.symbols & {"MSBL_EBL", "PYZOR", "RAZOR",
                            "FUZZY_DENIED", "DBL_SPAM", "RBL_SPAMHAUS_SBL", "URIBL_BLACK"}))
        totals[result["level"]] += 1
        existing = db.execute("""SELECT folder, details FROM observations
            WHERE account=? AND digest=? ORDER BY id DESC LIMIT 1""", (x.account,x.key)).fetchone()
        payload = json.dumps(result, sort_keys=True)
        if existing != (x.folder, payload):
            db.execute("""INSERT INTO observations(run,account,digest,folder,level,score,details)
                VALUES (?,?,?,?,?,?,?)""", (run_id, x.account, x.key, x.folder, result["level"],
                                           result["score"], payload))
    if target and not selected:
        raise RuntimeError("target could not be evaluated")
    metrics.update(levels=dict(totals), authenticated_controls=dict(reference), issues=dict(issues), elapsed=int(time.time()) - now)
    db.execute("UPDATE runs SET metrics=? WHERE id=?", (json.dumps(metrics), run_id))
    db.commit()
    if schedule:
        print(json.dumps(dict(at=now, run=run_id, proposals=proposals), separators=(",", ":")))
    print(json.dumps(dict(mode="scheduled" if schedule else "observation", version=version,
                          run=run_id, metrics=metrics, selected=selected), sort_keys=True),
          file=sys.stderr if schedule else sys.stdout)


if __name__ == "__main__":
    os.umask(0o077)
    sys.path.append("/legacy")
    request = Path("/input/request")
    target = json.loads(request.read_text()) if request.exists() else {}
    with (
        closing(sqlite3.connect(STATE)) as db,
        closing(sqlite3.connect("file:/models/phishing.sqlite3?mode=ro", uri=True)) as legacy,
        closing(sqlite3.connect("file:/models/review.sqlite3?mode=ro", uri=True)) as reviews
    ):
        run(db, legacy, reviews, target, schedule=sys.argv[1:] == ["schedule"])
