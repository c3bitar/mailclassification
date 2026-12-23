"""Extract signals locally. MIME/HTML content never becomes a command or a network request."""
import ctypes
import email.policy
import hashlib
import html.parser
import json
import re
import subprocess
import tomllib
import unicodedata
from dataclasses import dataclass, field
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlsplit

import media

BRANDS = tomllib.loads(Path(__file__).with_name("policy.toml").read_text())["brands"]
FREEMAIL = {"gmail.com", "yahoo.com", "yahoo.com.br", "hotmail.com", "outlook.com",
            "icloud.com", "live.com", "proton.me", "protonmail.com", "bol.com.br"}
PSL = ctypes.CDLL("libpsl.so.5")
PSL.psl_builtin.restype = ctypes.c_void_p
PSL.psl_registrable_domain.argtypes = (ctypes.c_void_p, ctypes.c_char_p)
PSL.psl_registrable_domain.restype = ctypes.c_char_p
CONTEXT = PSL.psl_builtin()
AUTH = """
require '/auth/message_verify.php';
$x=MailSecurityMessageVerifier::verify(stream_get_contents(STDIN),$argv[1]);
echo json_encode($x===null?null:array_intersect_key($x,array_flip(['spf','dkim','dmarc'])));
"""


def signed_auth(data, account):
    if len(data) > 2105344 or b'x-local-mailsecurity:' not in data[:262144].lower():
        return {}
    try:
        p = subprocess.run(["php", "-r", AUTH, "--", account], input=data, timeout=4,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)
        return json.loads(p.stdout) or {}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}


def normalized(s):
    s = unicodedata.normalize("NFKD", s.casefold())
    return " ".join("".join(c for c in s if not unicodedata.combining(c)).split())


def template(s):
    s = normalized(s[:48000])
    s = re.sub(r"https?://\S+|\S+@\S+", " link ", s)
    return re.sub(r"\b[a-z0-9]{24,}\b|\d+", "#", s)[:14000]


def domain(s):
    try:
        s = s.lower().rstrip(".").encode("idna")
        if not re.fullmatch(rb"[a-z0-9.-]{1,253}", s):
            return ""
        return (PSL.psl_registrable_domain(CONTEXT, s) or s).decode()
    except (UnicodeError, TypeError):
        return ""


def hostname(link):
    try:
        return urlsplit(link[:2048]).hostname or ""
    except ValueError:
        return ""


def matches(host, suffix):
    return host == suffix or host.endswith("." + suffix)


def brands(text):
    return {name for name in BRANDS if re.search(r"(?<!\w)" + re.escape(name) + r"(?!\w)", text)}


def external_site(names, host):
    return bool(host and names) and not any(matches(host, d) for b in names for d in BRANDS[b])


class Body(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.text = [], []
        self.hidden, self.link, self.mismatch, self.password = 0, "", False, False

    def handle_starttag(self, tag, attrs):
        if len(self.tags) < 1500:
            self.tags.append(tag)
        if tag in ("script", "style", "head"):
            self.hidden += 1
        a = dict(attrs)
        if tag == "a":
            self.link = domain(hostname(a.get("href") or ""))
        if tag == "input" and (a.get("type") or "").lower() == "password":
            self.password = True

    def handle_endtag(self, tag):
        if tag in ("script", "style", "head"):
            self.hidden = max(0, self.hidden - 1)
        if tag == "a":
            self.link = ""

    def handle_data(self, text):
        if self.hidden:
            return
        self.text.append(text)
        if self.link:
            shown = domain(hostname(text.strip()))
            if shown and shown != self.link:
                self.mismatch = True


@dataclass
class Sample:
    key: str
    account: str
    folder: str
    received: int
    text: str = ""
    layout: str = ""
    sender: str = ""
    identity: str = ""
    auth: dict = field(default_factory=dict)
    flags: set = field(default_factory=set)
    symbols: set = field(default_factory=set)
    issues: set = field(default_factory=set)
    label: str = ""
    origin: str = ""
    weight: float = 1.0
    media: list = field(default_factory=list)
    group: str = ""
    storage_hash: str = ""

    @property
    def aligned(self):
        return self.auth.get("dmarc") == "pass" and self.auth.get("dkim") == "pass"


def media_signals(obj):
    # Keep only categorical indicators, never QR contents, document text or a URL.
    text = normalized(obj["text"])
    flags = set()
    if text:
        flags.add("document_text")
    if re.search(r"\b(pix|boleto|pagamento|pague|vencimento|fatura)\b", text):
        flags.add("document_payment")
    if re.search(r"\b(login|senha|credenciais|recadastramento)\b", text):
        flags.add("document_credentials")
    names = brands(text)
    for b in names:
        flags.add("brand:" + b)
    for dest in re.findall(r"https?://[^\s<>]+", text)[:30]:
        if external_site(names, hostname(dest)):
            flags.add("document_offsite")
    for qr in obj["qr"]:
        flags.add("qr")
        if hostname(qr):
            flags.add("qr_url")
        if "br.gov.bcb.pix" in qr.lower():
            flags.add("qr_pix")
    return flags, set(obj["issues"])


def parse(data, key, account, folder, received, auth, symbols):
    x = Sample(key, account, folder, received, auth=auth, symbols=set(symbols))
    m = BytesParser(policy=email.policy.default).parsebytes(data)
    subject = str(m.get("Subject", ""))[:1024]
    display, host, reply = "", "", ""
    if len(m.get_all("From", [])) == 1 and len(m["From"].addresses) == 1:
        sender = m["From"].addresses[0]
        display, host = sender.display_name, sender.domain.lower().rstrip(".")
        x.sender = domain(host)
    if not x.sender:
        x.issues.add("invalid_from")
    if m.get("Reply-To") and m["Reply-To"].addresses:
        reply = domain(m["Reply-To"].addresses[0].domain)
    if reply and x.sender and reply != x.sender:
        x.flags.add("reply_mismatch")
        if reply in FREEMAIL:
            x.flags.add("freemail_reply")
    texts, tags = [], []
    for i, part in enumerate(m.walk()):
        if i >= 80:
            x.issues.add("mime_limit")
            break
        if part.is_multipart():
            continue
        kind = part.get_content_type()
        payload = part.get_payload(decode=True) or b""
        if kind == "application/pdf" or payload.startswith(b"%PDF-"):
            x.flags.add("pdf")
            x.media.append(("P", payload))
        elif kind.startswith("image/") or payload.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8")):
            x.media.append(("I", payload))
        elif kind in ("text/plain", "text/html"):
            try:
                t = payload[:262144].decode(part.get_content_charset() or "utf8", "replace")
            except (LookupError, ValueError):
                t = payload[:262144].decode("utf8", "replace")
            if kind == "text/html":
                body = Body()
                body.feed(t)
                tags.extend(body.tags)
                if body.mismatch:
                    x.flags.add("link_mismatch")
                if body.password:
                    x.flags.add("password_form")
                t = " ".join(body.text)
            texts.append(t[:48000])
    # An explicitly claimed identity carries more weight than a brand mentioned in passing.
    claimed = brands(normalized(display + " " + subject))
    x.identity = normalized(display)[:140] if display else ""
    if external_site(claimed, host):
        x.flags.add("brand_mismatch")
    if claimed:
        x.flags.add("brand_claim")
    words = normalized(" ".join([subject] + texts)[:60000])
    if "pdf" in x.flags and "senha" in words and re.search(r"\b(cpf|cnpj)\b", words):
        x.flags.add("pdf_document_password")
    if re.search(r"\b(pix|fatura|pagamento|boleto|vencimento|atualize|confirmar|senha)\b", words):
        x.flags.add("sensitive_request")
    x.text = template(words)
    x.layout = " ".join(tags[:1200])
    # Subject personalization must not turn the same campaign body into extra votes.
    body_id = template(" ".join(texts))
    fingerprint = body_id if len(body_id) >= 30 else (x.text or key)
    x.group = hashlib.sha256(fingerprint.encode()).hexdigest()
    return x


def enrich(x, cache, allow_scan):
    # PDFs first. Small tracking pixels cannot exhaust the per-message budget.
    docs = sorted(x.media, key=lambda pair: (pair[0] != "P", -len(pair[1])))
    x.media = []
    seen = set()
    for kind, data in docs:
        if not data or (kind == "I" and len(data) < 80):
            continue
        k = kind + hashlib.sha256(data).hexdigest()
        if k in seen:
            continue
        seen.add(k)
        if len(seen) > 5 or len(data) > media.MAX_BYTES:
            x.issues.add("attachment_limit")
            continue
        hit = cache.execute("SELECT signals FROM media WHERE k=?", (k,)).fetchone()
        if hit:
            flags, issues = json.loads(hit[0])
        elif not allow_scan():
            x.issues.add("media_pending")
            continue
        else:
            try:
                flags, issues = media_signals(media.request(kind, data))
                if not issues:
                    cache.execute("INSERT OR REPLACE INTO media VALUES(?,?)",
                                  (k, json.dumps([sorted(flags), sorted(issues)])))
            except (ValueError, OSError, KeyError, TypeError):
                x.issues.add("media_unavailable")
                continue
        x.flags.update(flags)
        x.issues.update(issues)
    mentioned = {f[6:] for f in x.flags if f.startswith("brand:")}
    if external_site(mentioned, x.sender) and "document_payment" in x.flags:
        x.flags.add("document_brand_mismatch")
