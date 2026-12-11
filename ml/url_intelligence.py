"""Versioned URL-text classifier and exact historical threat records."""
import hashlib
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
from scipy.special import expit
from sklearn.feature_extraction.text import HashingVectorizer

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / "models" / "url-intelligence" / "kaggle-v1.npz"
SOURCE = "Kaggle / Phishing Site URLs"
TEXT = HashingVectorizer(analyzer="char", ngram_range=(3, 5), n_features=2**18,
                         lowercase=False, dtype=np.float32)
# Only high agreement on a retrieved page qualifies for a low-risk result.
PASS_LIMIT = 0.20
URL_WARNING = 0.90


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def text_features(url):
    parts = urlsplit(url)
    # Match the training source, where the scheme is frequently absent.
    # Query values do not enter the text classifier.
    return (parts.netloc.lower() + (parts.path or "/")[:512]).lower()


@lru_cache(maxsize=1)
def intelligence():
    with np.load(ARTIFACT, allow_pickle=False) as bundle:
        return (frozenset(bundle["bad_keys"].tolist()), bundle["weights"],
                float(bundle["intercept"].item()), str(bundle["version"].item()))


def lookup(url):
    records, _, _, version = intelligence()
    address = url.split("://", 1)[1]
    keys = (digest(url).encode("ascii"), digest("//" + address).encode("ascii"))
    return any(key in records for key in keys), version


def url_risk(url):
    _, weights, intercept, _ = intelligence()
    return float(expit((TEXT.transform([text_features(url)]) @ weights)[0] + intercept))


def decision(page_available, primary, auxiliary):
    if primary["verdict"] == "Phishing" or auxiliary >= URL_WARNING:
        return "Phishing"
    if page_available and max(primary["risk_score"], auxiliary) <= PASS_LIMIT:
        return "Legitimate"
    return "Inconclusive"
