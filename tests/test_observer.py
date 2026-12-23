import io
import os
import sqlite3
import sys
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server/observer"))
from features import Sample, domain, parse, media_signals, signed_auth, template
from model import Classifier, label, unique, validate
import observer
import media


def case(sender="Fatura Itaú <card@itau.example.org>", reply="billing@gmail.com"):
    m = EmailMessage()
    m["From"] = sender
    m["Reply-To"] = reply
    m["Subject"] = "Fatura do cartão Itaú"
    m["X-Local-Phishing"] = "Confirmed"
    m["Authentication-Results"] = "attacker; dmarc=pass"
    m.set_content("PDF da fatura, senha são os primeiros dígitos do CNPJ.")
    m.add_attachment(b"%PDF-1", maintype="application", subtype="pdf")
    return m.as_bytes()


class Signals(unittest.TestCase):
    def test_suspicious_invoice(self):
        x = parse(case(), "x", "u", "Spam", 1,
                  dict(spf="softfail", dkim="none", dmarc="none"), ["FUZZY_DENIED","PYZOR"])
        r = Classifier([]).assess(x)
        self.assertEqual((r["score"], r["level"]), (95,"high"))
        self.assertFalse(r["external_phishing"])
        self.assertTrue(r["observation_only"])

    def test_scheduled_candidates(self):
        x = Sample("d", "user", "Spam", 1, storage_hash="source")
        for folder in ("Phishing.Hide", "Trash", "Phishing"):
            x.folder = folder
            self.assertIsNone(observer.proposal(x, {"score": 100}, set()))
        for folder in ("Trash.Hide", "Indesejados.Hide", "Spam.Hide"):
            x.folder = folder
            result = dict(score=0, reasons={})
            self.assertEqual(observer.proposal(x, result, set())["folder"], folder)
            self.assertIsNone(observer.proposal(x, result, {"d"}))
        x.folder = "INBOX"
        result = dict(score=95, reasons={"pyzor": 10, "fuzzy_denied": 10, "other": 75})
        self.assertEqual(observer.proposal(x, result, set())["base"], 75)
        self.assertIsNone(observer.proposal(x, result, {"d"}))
        self.assertIsNone(observer.proposal(x, dict(result, score=79), set()))
        x.issues.add("no_recent_scan")
        self.assertEqual(observer.proposal(x, dict(result, score=75), set())["base"], 75)
        x.label = "legitimate"
        self.assertIsNone(observer.proposal(x, result, set()))

    def test_signed_or_missing(self):
        data = case("Itaú <a@b.itau.com.br>", "contact@itau.com.br")
        self.assertFalse(signed_auth(data, "a@example.org"))
        x = parse(data, "x","u","INBOX", 1, {}, [])
        self.assertNotIn("brand_mismatch",x.flags)
        self.assertNotIn("reply_mismatch",x.flags)
        self.assertEqual(Classifier([]).assess(x)["score"],10)
        self.assertEqual(domain("itau.com.br.evil.com.br"), "evil.com.br")

    def test_signed_history_requires_prior_delivery(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        observer.initialize(db)
        x = Sample("x","u","Spam",200, sender="example.org",auth={"dkim":"pass","dmarc":"pass"})
        for user, k, ts in [("u","a",100),("v","b",120),("u","x",155),("u","c",300)]:
            db.execute("INSERT INTO contacts VALUES(?,?,?,?,?)",
                       (user,observer.hash_id("example.org"),k,ts,observer.hash_id("example")))
        self.assertEqual(observer.history(db,x)["previous"],1)

    def test_weak_signals_and_feeds(self):
        x = Sample("x","u","Spam",2,symbols={"PYZOR","FUZZY_DENIED","PYZOR_FAIL"})
        self.assertEqual(Classifier([]).assess(x)["level"],"insufficient")
        x.symbols.add("PHISHED_PHISHTANK")
        self.assertEqual(Classifier([]).assess(x)["score"],100)

    def test_prior_and_correction(self):
        x = Sample("x","u","Phishing.Hide", 1)
        label(x,"correct",None)
        self.assertEqual(x.label,"")
        label(x,"reported",None)
        self.assertEqual(x.label,"phishing")
        label(x,"reported","legitimate")
        self.assertEqual(x.label,"legitimate")
        for f in ("INBOX","Trash.Hide","Spam","Phishing","Indesejados"):
            y = Sample("a","b",f,1)
            label(y,None,None)
            self.assertFalse(y.label)
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        observer.initialize(db)
        db.execute("INSERT INTO excluded VALUES ('reserved')")
        with self.assertRaises(ValueError):
            observer.feedback(db,dict(account="u",digest="reserved",feedback="legitimate"))

    def test_similarity_holdout_and_conflict(self):
        def sample(txt, k, label):
            return Sample(k,"u","INBOX",1,text=txt,group=k,label=label)
        a = sample("atualize as credenciais para receber o cartao novo imediatamente","a","phishing")
        a.layout="html body table tbody tr td div a img span br strong p"
        b = sample("newsletter sobre os novos produtos da semana","b","spam")
        c = sample("reuniao da equipe de segunda no escritorio de vendas","c","legitimate")
        temp = sample("atualize as credenciais para receber o cartao novo agora","d","")
        temp.layout=a.layout
        model = Classifier([a,b,c])
        result = model.assess(temp)
        self.assertIn("phishing",result["estimates"])
        self.assertGreater(result["text_similarity"]["phishing"],0.7)
        self.assertEqual(result["html_similarity"]["phishing"],1.0)
        self.assertEqual(validate([a,b,c])["campaigns"],3)
        self.assertEqual(unique([a,a,b,c])[1],0)
        self.assertEqual(len(unique([a,a,b,c])[0]),3)
        self.assertEqual(unique([a,sample(a.text,"a","legitimate")]),([],1))
        self.assertEqual(template("Fatura 123 CPF 456"),template("Fatura 765 CPF 654"))

    def test_document_risk(self):
        f, _ = media_signals({"text":"Itaú pagamento PIX https://outside.example",
                              "qr":["https://example.org", "000201br.gov.bcb.pix"],"issues":[]})
        self.assertTrue({"document_offsite","qr_url","qr_pix","document_payment"} <= f)

    def test_stale_scans_and_spoofed_headers(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        observer.initialize(db)
        db.execute('INSERT INTO scans VALUES (?,?,?)',
                   ('x', 1, '{"is_skipped":false,"symbols":["PHISHED_OPENPHISH"]}'))
        self.assertEqual(observer.evidence([db], "x", 9), ["PHISHED_OPENPHISH"])
        self.assertEqual(observer.evidence([db], "x", 30000), [])
        self.assertEqual(observer.evidence([db], "y", 9), [])

    def test_subject_changes_do_not_create_training_examples(self):
        data = case()
        a = parse(data, "a", "user", "Spam", 1, {}, [])
        b = parse(b"Subject: Another subject\n" + data, "b", "user", "Spam", 2, {}, [])
        self.assertEqual(a.group, b.group)

    def test_authenticated_domain_boundary(self):
        for host, expected in [("itau.com.br",False),("cards.itau.com.br",False),
                               ("notitau.com.br",True),("itau.com.br.example.org",True)]:
            data = case("Itaú <a@" + host + ">", "b@" + host)
            x = parse(data, host, "u", "INBOX", 1, {"dkim":"pass", "dmarc":"pass"}, [])
            self.assertEqual("brand_mismatch" in x.flags, expected)


class Attachments(unittest.TestCase):
    def test_real_tools(self):
        import qrcode
        from PIL import Image,ImageDraw,ImageFont
        qr = qrcode.make("https://example.invalid/qr").convert("RGB")
        sheet = Image.new("RGB",(1000,700),"white")
        sheet.paste(qr,(280,280))
        font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",62)
        ImageDraw.Draw(sheet).text((30,45), "PAGAMENTO FATURA",fill="black",font=font)
        cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                for kind,fmt in [(b"I","PNG"),(b"P","PDF")]:
                    out = io.BytesIO()
                    sheet.save(out,fmt)
                    r = media.extract(kind,out.getvalue())
                    self.assertIn("FATURA",r["text"].upper())
                    self.assertIn("https://example.invalid/qr",r["qr"])
                    self.assertFalse(r["issues"])
                self.assertIn("pdf_locked_or_invalid",media.extract(b"P",b"bad")["issues"])
            finally:
                os.chdir(cwd)


if __name__=="__main__":
    unittest.main()
