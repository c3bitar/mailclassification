"""Shadow classifier: decisions are suggestions only. No transport or IMAP functions."""
from collections import Counter, defaultdict

import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction import DictVectorizer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import GroupKFold

EXTERNAL = {"PHISHED_OPENPHISH", "PHISHED_PHISHTANK", "DBL_PHISH", "DBL_ABUSE_PHISH",
            "SURBL_HASHBL_PHISH", "PH_SURBL_MULTI", "LOCAL_PHISHING_CONFIRMED"}
LOCAL = {"PHISHING", "PHISHING_OWN_DOMAIN", "HACKED_WP_PHISHING", "PHISHED_GENERIC_SERVICE"}


def label(x, prior, correction):
    if correction:
        x.label, x.origin = correction, "review"
    elif x.folder == "Phishing.Hide" and prior in ("confirmed", "reported"):
        x.label, x.origin = "phishing", prior
    elif x.folder == "Spam.Hide" and not (x.symbols & EXTERNAL or prior in ("confirmed", "reported")):
        x.label, x.origin, x.weight = "spam", "folder", 0.5
    elif x.folder == "Indesejados.Hide" and not (x.symbols & EXTERNAL or prior in ("confirmed", "reported")):
        x.label, x.origin, x.weight = "unwanted", "folder", 0.35
    # INBOX, recoveries, Trash.Hide and previous predictions have no implicit label.


def unique(rows):
    groups = defaultdict(list)
    for x in rows:
        if x.label and len(x.text) >= 30:
            groups[x.group].append(x)
    samples, conflicts = [], 0
    for group in groups.values():
        preferred = [x for x in group if x.origin == "review"] or group
        if len({x.label for x in preferred}) > 1:
            conflicts += 1
            continue
        samples.append(max(preferred, key=lambda x: x.weight))
    return samples, conflicts


def vectors(kind):
    if kind == "text":
        return TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True,
                               max_features=32000, dtype=np.float32)
    return TfidfVectorizer(token_pattern=r"(?u)\b\w+\b", ngram_range=(3, 5),
                           max_features=8000, dtype=np.float32)


def campaigns(samples):
    # Group near copies before fitting any model. Each fold learns a new vocabulary.
    parent = list(range(len(samples)))

    def find(i):
        while i != parent[i]:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    if samples:
        matrix = vectors("text").fit_transform([s.text for s in samples])
        for i, row in enumerate(matrix):
            close = (row @ matrix[:i].T).tocoo()
            for j, similarity in zip(close.col, close.data):
                if similarity >= 0.80:
                    parent[find(i)] = find(int(j))
    return [find(i) for i in range(len(samples))]


class Classifier:
    @staticmethod
    def context(x):
        # Never expose folder, recipient, labels, review status or raw addresses to the model.
        result = {f: 1 for f in x.flags if f != "selected" and not f.startswith("brand:")}
        result.update({k + "=" + v: 1 for k, v in x.auth.items()})
        return result

    def __init__(self, samples):
        self.samples = samples
        self.fit = None
        self.text = self.layout = None
        if not samples:
            return
        self.labels = np.array([x.label for x in samples])
        self.text = vectors("text")
        self.matrix = self.text.fit_transform([x.text for x in samples])
        if any(len(x.layout.split()) >= 10 for x in samples):
            self.layout = vectors("layout")
            self.structure = self.layout.fit_transform([x.layout for x in samples])
        if len(set(self.labels)) >= 2:
            self.extra = DictVectorizer()
            signals = self.extra.fit_transform([self.context(x) for x in samples])
            # Full inverse-frequency weighting can over-promote rare classes on a small corpus.
            counts = Counter(self.labels)
            weights = [x.weight / np.sqrt(counts[x.label]) for x in samples]
            self.fit = LogisticRegression(max_iter=400, C=2, random_state=42, solver="lbfgs")
            self.fit.fit(hstack([self.matrix, signals]), self.labels,
                         sample_weight=np.array(weights) / np.mean(weights))

    def signals(self, x):
        if self.text is None:
            return {}, {}, {}
        text = self.text.transform([x.text])
        text_sim = (text @ self.matrix.T).toarray()[0]
        html_sim = np.zeros(len(self.samples))
        if self.layout and len(x.layout.split()) >= 10:
            html_sim = (self.layout.transform([x.layout]) @ self.structure.T).toarray()[0]

        def maxima(scores):
            return {str(name): round(float(scores[self.labels == name].max()), 3)
                    for name in sorted(set(self.labels))}

        estimates = {}
        if self.fit and text.nnz:
            features = hstack([text, self.extra.transform([self.context(x)])])
            estimates = {str(k): round(float(v), 3) for k, v in
                         zip(self.fit.classes_, self.fit.predict_proba(features)[0])}
        return maxima(text_sim), maxima(html_sim), estimates

    def assess(self, x, history=None):
        text, html, estimates = self.signals(x)
        auth, flags = x.auth, x.flags
        scores = {}
        if "brand_mismatch" in flags:
            scores["brand_mismatch"] = 30
        elif "document_brand_mismatch" in flags:
            scores["document_brand_mismatch"] = 15
        if "freemail_reply" in flags:
            scores["freemail_reply"] = 20
        elif "reply_mismatch" in flags:
            scores["reply_mismatch"] = 5
        if auth.get("spf") in ("softfail", "fail"):
            scores["spf_negative"] = 10
        if auth.get("dkim") == auth.get("dmarc") == "none":
            scores["dkim_dmarc_absent"] = 5
        elif auth.get("dmarc") == "fail":
            scores["dmarc_fail"] = 10
        if "pdf_document_password" in flags:
            scores["pdf_document_password"] = 10
        if "PYZOR" in x.symbols:
            scores["pyzor"] = 10
        if "FUZZY_DENIED" in x.symbols:
            scores["fuzzy_denied"] = 10
        if x.symbols & LOCAL:
            scores["rspamd_local_phishing"] = 20
        if "link_mismatch" in flags or "password_form" in flags:
            scores["html_deception"] = 20
        if flags & {"qr_url", "qr_pix", "document_offsite"} and flags & {
                "document_payment", "document_credentials", "sensitive_request"}:
            scores["document_request"] = 10

        def distinctive(sim, threshold):
            other = max([v for k, v in sim.items() if k != "phishing"] or [0])
            return sim.get("phishing", 0) >= max(threshold, other + 0.12)

        if distinctive(text, 0.72):
            scores["similar_text"] = 20
        if distinctive(html, 0.84) and text.get("phishing", 0) >= 0.32:
            scores["similar_html"] = 10
        if estimates.get("phishing", 0) >= 0.70:
            scores["logistic"] = 10
        if history:
            if history["previous"] >= 3 and x.aligned and "brand_mismatch" not in flags:
                scores["known_authenticated_sender"] = -10
            elif history["different_sender"] and "brand_mismatch" in flags:
                scores["changed_sender"] = 5
        total = min(100, max(0, sum(scores.values())))
        confirmed = sorted(x.symbols & EXTERNAL)
        if confirmed:
            total = 100
        level = ("high" if total >= 80 else "probable" if total >= 60
                 else "review" if total >= 30 else "insufficient")
        return dict(score=total, level=level, reasons=scores, external_phishing=confirmed,
                    text_similarity=text, html_similarity=html, estimates=estimates,
                    authentication=auth, indicators=sorted(flags), issues=sorted(x.issues),
                    history=history, observation_only=True)


def validate(samples):
    groups = campaigns(samples)
    metrics = {"campaigns": len(set(groups)), "samples": dict(Counter(x.label for x in samples))}
    if len(set(groups)) < 3 or len({x.label for x in samples}) < 2:
        return dict(metrics, status="insufficient")
    actual, predicted, logistic, review = [], [], [], []
    for train, test in GroupKFold(n_splits=min(5, len(set(groups)))).split(samples, groups=groups):
        model = Classifier([samples[i] for i in train])
        for i in test:
            x = samples[i]
            actual.append(x.label == "phishing")
            assessment = model.assess(x)
            predicted.append(assessment["score"] >= 80)
            review.append(assessment["score"] >= 30)
            estimates = assessment["estimates"]
            logistic.append(bool(estimates and max(estimates, key=estimates.get) == "phishing"))
    def performance(votes):
        tn, fp, fn, tp = map(int, confusion_matrix(actual, votes, labels=[False, True]).ravel())
        return dict(tp=tp, fp=fp, tn=tn, fn=fn,
                    precision=round(tp/(tp+fp), 3) if tp+fp else None,
                    recall=round(tp/(tp+fn), 3) if tp+fn else None)
    return dict(metrics, status="experimental", high=performance(predicted), review=performance(review),
                logistic=performance(logistic),
                legitimate_validation=bool(metrics["samples"].get("legitimate")))
