"""Versioned feature schema and inference for trusted local model releases."""
from collections import Counter
from functools import lru_cache
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import re
from urllib.parse import urlsplit, urlunsplit

import joblib
import numpy as np
import sklearn
from sklearn.base import BaseEstimator, TransformerMixin
import tldextract
from .tokens import buckets, sparse_rows


SCHEMA_VERSION = "linksentry-2"
BENCHMARK_FIELDS = ["empty_title", "external_favicon", "submit_email", "domain_age", "nb_extCSS", "login_form"]
URL_FIELDS = [
    "url_length", "host_length", "host_dots", "url_dots", "hyphens", "https", "is_ip",
    "path_length", "path_segments", "query_length", "query_keys", "digit_fraction",
    "host_digit_fraction", "percent_count", "underscore_count", "equals_count",
    "ampersand_count", "at_count", "host_entropy", "longest_word", "mean_word_length",
    "host_punycode", "host_has_www", "subdomain_depth", "sensitive_words",
]
LEGACY_URL_FIELDS = URL_FIELDS.copy()
LEGACY_ARMS = {"url_only": LEGACY_URL_FIELDS, "combined": LEGACY_URL_FIELDS + BENCHMARK_FIELDS}
URL_FIELDS += [
    "domain_length", "suffix_length", "host_hyphens", "host_max_run", "url_digit_run",
    "host_longest_word", "path_longest_word", "path_shortest_word", "path_word_count",
    "path_mean_word", "path_entropy", "has_explicit_port", "double_path_slash",
    "file_extension_length", "path_has_encoded_char", "query_has_encoded_char",
    "suffix_com", "suffix_org", "suffix_net", "suffix_edu_gov", "suffix_country_code",
]
BENCHMARK_FIELDS += [
    "nb_hyperlinks", "ratio_intHyperlinks", "ratio_extHyperlinks", "ratio_intMedia",
    "ratio_extMedia", "links_in_tags", "safe_anchor", "domain_in_title", "domain_with_copyright",
]
FIELDS = URL_FIELDS + BENCHMARK_FIELDS
ARMS = {"url_only": URL_FIELDS, "combined": FIELDS}
SUFFIXES = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
WORDS = re.compile(r"[A-Za-z0-9]+")
SENSITIVE_WORDS = {"login", "account", "signin", "auth", "payment", "confirm", "verify",
                   "secure", "security", "update", "password", "wallet", "verification"}


@lru_cache(maxsize=8192)
def registered_domain(host):
    host = host.lower().rstrip(".").encode("idna").decode("ascii")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return SUFFIXES(host).top_domain_under_public_suffix or host


def url_parts(url):
    if not isinstance(url, str):
        raise ValueError("Enter a complete HTTP or HTTPS address.")
    raw = url.strip().split("#", 1)[0]
    if not raw or len(raw) > 8192 or "\\" in raw or any(c.isspace() or ord(c) < 32 for c in raw):
        raise ValueError("Enter one complete HTTP or HTTPS address.")
    p = urlsplit(raw)
    if p.scheme not in {"http", "https"} or not p.hostname or p.username is not None or p.password is not None:
        raise ValueError("Enter an HTTP or HTTPS address without embedded credentials.")
    host = p.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    if not host or any(c in host for c in "%/@?#"):
        raise ValueError("Enter a valid hostname.")
    port = p.port
    auth = f"[{host}]" if ":" in host else host
    if port is not None and port != (443 if p.scheme == "https" else 80):
        auth += f":{port}"
    normalized = urlunsplit((p.scheme, auth, p.path or "/", p.query, ""))
    return raw, p, host, normalized


def lexical(url):
    raw, p, host, _ = url_parts(url)
    try:
        ipaddress.ip_address(host)
        is_ip = 1
    except ValueError:
        is_ip = 0
    words = WORDS.findall(host + "/" + p.path + "?" + p.query)
    sizes = [len(word) for word in words]
    frequencies = [n / len(host) for n in Counter(host).values()]
    sub = "" if is_ip else SUFFIXES(host).subdomain
    fields = {
        "url_length": len(raw), "host_length": len(host), "host_dots": host.count("."),
        "url_dots": raw.count("."), "hyphens": raw.count("-"), "https": int(p.scheme == "https"),
        "is_ip": is_ip, "path_length": len(p.path), "path_segments": sum(bool(s) for s in p.path.split("/")),
        "query_length": len(p.query), "query_keys": sum(bool(s) for s in p.query.split("&")),
        "digit_fraction": sum(c.isdigit() for c in raw) / len(raw),
        "host_digit_fraction": sum(c.isdigit() for c in host) / len(host),
        "percent_count": raw.count("%"), "underscore_count": raw.count("_"), "equals_count": raw.count("="),
        "ampersand_count": raw.count("&"), "at_count": raw.count("@"),
        "host_entropy": -sum(v * math.log2(v) for v in frequencies),
        "longest_word": max(sizes, default=0), "mean_word_length": sum(sizes) / max(1, len(sizes)),
        "host_punycode": int(any(label.startswith("xn--") for label in host.split("."))),
        "host_has_www": int(host.startswith("www.")), "subdomain_depth": sub.count(".") + 1 if sub else 0,
        "sensitive_words": sum(word.lower() in SENSITIVE_WORDS for word in words),
    }
    suffix = SUFFIXES(host)
    host_words = WORDS.findall(host)
    path_words = WORDS.findall(p.path)
    sizes = [len(word) for word in path_words]
    suffix_last = suffix.suffix.rsplit(".", 1)[-1]
    path_tail = p.path.rsplit("/", 1)[-1]
    fields.update(
        domain_length=len(suffix.domain), suffix_length=len(suffix.suffix),
        host_hyphens=host.count("-"), host_max_run=max((len(m.group(0)) for m in re.finditer(r"(.)\1*", host)), default=0),
        url_digit_run=max((len(v) for v in re.findall(r"[0-9]+", raw)), default=0),
        host_longest_word=max(map(len, host_words), default=0), path_longest_word=max(sizes, default=0),
        path_shortest_word=min(sizes, default=0), path_word_count=len(sizes),
        path_mean_word=sum(sizes)/max(1, len(sizes)), has_explicit_port=int(p.port is not None),
        path_entropy=-sum((v/len(p.path))*math.log2(v/len(p.path)) for v in Counter(p.path).values()),
        double_path_slash=int("//" in p.path), file_extension_length=len(path_tail.rsplit(".", 1)[1]) if "." in path_tail else 0,
        path_has_encoded_char=int("%" in p.path), query_has_encoded_char=int("%" in p.query),
        suffix_com=int(suffix_last=="com"), suffix_org=int(suffix_last=="org"),
        suffix_net=int(suffix_last=="net"), suffix_edu_gov=int(suffix_last in {"edu","gov"}),
        suffix_country_code=int(len(suffix_last)==2),
    )
    fields["_url_buckets"] = buckets(host, p.path)
    return fields


def vector(fields, names=FIELDS):
    result = []
    for name in names:
        value = fields.get(name)
        if value is None or value == "":
            result.append(np.nan)
            continue
        number = float(value)
        result.append(number if math.isfinite(number) and number >= 0 else np.nan)
    return result


@lru_cache(maxsize=8)
def _load_families(path, digest, mtime_ns, size):
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError("The classifier comparison file failed its integrity check.")
    bundle = joblib.load(path)
    if bundle["schema_version"] != SCHEMA_VERSION or len(bundle["models"]) != 5:
        raise ValueError("Invalid classifier comparison bundle.")
    return bundle["models"]


def family_predictions(directory, fields):
    """Return the five numeric classifiers' individual calibrated decisions."""
    folder = Path(directory)
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    digest = manifest.get("families_sha256")
    if digest is None:
        return []
    if manifest.get("schema_version") != SCHEMA_VERSION or manifest.get("features") != ARMS:
        raise ValueError("Incompatible classifier comparison schema.")
    if not np.isfinite(vector(fields, LEGACY_URL_FIELDS)).all():
        raise ValueError("Incomplete address features.")
    if not np.isfinite(vector(fields, ["empty_title","external_favicon","login_form","nb_extCSS"])).any():
        raise ValueError("Page evidence is unavailable.")
    path = folder / "families.joblib"
    stat = path.stat()
    families = _load_families(path, digest, stat.st_mtime_ns, stat.st_size)
    x = np.asarray([vector(fields, manifest["features"]["combined"])])
    output = []
    for name, model in families.items():
        score = float(numeric_probabilities(model,x)[0])
        warned = score >= model["threshold"]
        output.append({"name": name, "verdict": "Phishing" if warned else "Legitimate",
                       "confidence": score if warned else 1-score, "risk_score":score,
                       "threshold": model["threshold"]})
    return output


class CorrelationFilter(TransformerMixin, BaseEstimator):
    """Keep nonconstant columns and the first column of each highly correlated pair."""
    def __init__(self, cutoff=0.985):
        self.cutoff = cutoff

    def fit(self, X, y=None):
        X = np.asarray(X, dtype=float)
        active = np.flatnonzero(np.std(X, axis=0) > 1e-10)
        if not len(active):
            raise ValueError("Training features have no variance.")
        corr = np.atleast_2d(np.corrcoef(X[:, active], rowvar=False))
        kept = []
        for i in range(len(active)):
            if not kept or np.all(np.abs(corr[i, kept]) < self.cutoff):
                kept.append(i)
        self.keep_ = active[kept]
        return self

    def transform(self, X):
        return np.asarray(X)[:, self.keep_]


class DenseWeights:
    """Inference-only copy of a fitted Keras ReLU/sigmoid network."""
    def __init__(self, weights):
        self.weights = [np.asarray(w, dtype=np.float32) for w in weights]

    def predict_proba(self, X):
        a = np.asarray(X, dtype=np.float32)
        for w, b in zip(self.weights[:-2:2], self.weights[1:-2:2]):
            a = np.maximum(a @ w + b, 0)
        z = np.clip((a @ self.weights[-2] + self.weights[-1]).ravel(), -70, 70)
        s = 1 / (1 + np.exp(-z))
        return np.column_stack([1 - s, s])


def load_release(directory):
    folder = Path(directory)
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    supported = {"linksentry-1": LEGACY_ARMS, SCHEMA_VERSION: ARMS}
    if manifest["schema_version"] not in supported or manifest["features"] != supported[manifest["schema_version"]]:
        raise ValueError("Incompatible model feature schema.")
    model_file = folder / "model.joblib"
    if hashlib.sha256(model_file.read_bytes()).hexdigest() != manifest["sha256"]:
        raise ValueError("The model file failed its integrity check.")
    if manifest.get("sklearn_version") != sklearn.__version__:
        raise ValueError("Install the scikit-learn version recorded in the release manifest.")
    if manifest.get("families_sha256"):
        comparisons = folder / "families.joblib"
        stat = comparisons.stat()
        _load_families(comparisons, manifest["families_sha256"], stat.st_mtime_ns, stat.st_size)
    bundle = joblib.load(model_file)  # Only locally generated, administrator-approved releases.
    if bundle["schema_version"] != manifest["schema_version"] or set(bundle["models"]) != set(ARMS):
        raise ValueError("Invalid model release.")
    return bundle


def numeric_probabilities(model, X):
    raw = model["classifier"].predict_proba(model["preprocessor"].transform(X))[:, 1]
    logits = np.log(np.clip(raw, 1e-7, 1 - 1e-7) / np.clip(1 - raw, 1e-7, 1.0))
    return model["calibrator"].predict_proba(logits.reshape(-1, 1))[:, 1]


def text_probabilities(branch, sparse):
    margins = np.asarray(branch["classifier"].decision_function(sparse)).reshape(-1, 1)
    return branch["calibrator"].predict_proba(margins)[:, 1]


def mixed_probabilities(branch, numeric, text):
    mixture = np.clip((1 - branch["weight"])*numeric + branch["weight"]*text, 1e-7, 1-1e-7)
    return branch["blend_calibrator"].predict_proba(np.log(mixture/(1-mixture)).reshape(-1,1))[:,1]


def probabilities(model, X, token_rows=None):
    numeric = numeric_probabilities(model, X)
    branch = model.get("text_branch")
    if branch is None or token_rows is None:
        return numeric
    valid = [i for i, row in enumerate(token_rows) if row]
    if valid:
        scores = text_probabilities(branch, sparse_rows([token_rows[i] for i in valid]))
        numeric[valid] = mixed_probabilities(branch, numeric[valid], scores)
    return numeric


def describe_feature(name, value):
    flag_text = {
        "https": ("The address uses HTTP", "The address uses HTTPS"),
        "is_ip": ("The address uses a domain name", "The address uses a numeric IP address"),
        "host_punycode": ("The host has no encoded internationalized label", "The host includes an encoded internationalized label"),
        "host_has_www": ("The host omits the www prefix", "The host starts with www"),
        "empty_title": ("The page has a title", "The page has no visible title text"),
        "external_favicon": ("No external site icon was observed", "The site icon is hosted on another domain"),
        "submit_email": ("No form submits to an email address", "A form submits to an email address"),
        "login_form": ("No empty, placeholder or external form destination was observed",
                       "A form has an empty, placeholder or external destination"),
        "domain_in_title": ("The domain label appears in the page title", "The page title omits the domain label"),
        "domain_with_copyright": ("No unmatched copyright notice was observed",
                                  "A copyright or trademark notice appears without the domain label nearby"),
    }
    if name in flag_text:
        return flag_text[name][int(bool(value))]
    text = {
        "url_length": "The address contains {v} characters", "host_length": "The hostname contains {v} characters",
        "host_dots": "The hostname contains {v} dots", "url_dots": "The address contains {v} dots",
        "hyphens": "The address contains {v} hyphens", "path_length": "The path contains {v} characters",
        "path_segments": "The path has {v} segments", "query_length": "The query contains {v} characters",
        "query_keys": "The query has {v} parts", "percent_count": "The address contains {v} percent signs",
        "underscore_count": "The address contains {v} underscores", "equals_count": "The address contains {v} equals signs",
        "ampersand_count": "The address contains {v} ampersands", "at_count": "The address contains {v} at-signs",
        "longest_word": "The longest sequence of letters or digits in the address is {v} characters",
        "subdomain_depth": "The hostname has {v} subdomain levels",
        "sensitive_words": "The address contains {v} account or security terms",
        "domain_age": "Registration records place this domain's age at {v} days",
        "nb_extCSS": "The page loads {v} stylesheets from other domains",
        "nb_hyperlinks": "The page contains {v} counted link and resource references",
        "path_word_count": "The path contains {v} letter or digit sequences",
        "url_digit_run": "The longest digit sequence in the address contains {v} digits",
        "host_hyphens": "The hostname contains {v} hyphens",
    }
    if name in text:
        return text[name].format(v=int(value))
    if name in ("digit_fraction", "host_digit_fraction"):
        place = "address" if name == "digit_fraction" else "hostname"
        return f"Digits make up {value:.0%} of the {place}"
    if name == "mean_word_length":
        return f"Letter and digit sequences in the address average {value:.1f} characters"
    return None


def local_reasons(model, names, features, score, warned, text_score=None):
    """Report directional single-feature effects relative to training medians.

    This is a local sensitivity check. Effects can interact; the values are
    neither additive attributions nor causal explanations.
    """
    values = features[0]
    medians = model["preprocessor"].steps[0][1].statistics_
    candidates = np.flatnonzero(np.isfinite(values) & np.isfinite(medians) & (values != medians))
    if not len(candidates):
        return []
    batches = np.repeat(features, len(candidates), axis=0)
    batches[np.arange(len(candidates)), candidates] = medians[candidates]
    alternative_scores = numeric_probabilities(model, batches)
    if text_score is not None:
        alternative_scores = mixed_probabilities(model["text_branch"], alternative_scores, text_score)
    effects = (score - alternative_scores) * (1 if warned else -1)
    direction = "raised" if warned else "lowered"
    reasons = []
    for index in np.argsort(-effects):
        if effects[index] < 0.005:
            break
        column = candidates[index]
        observation = describe_feature(names[column], values[column])
        if observation:
            reasons.append(f"{observation}. This {direction} the model's phishing score relative to its training baseline.")
        if len(reasons) == 2:
            break
    return reasons


def predict(bundle, fields, arm="combined", explain=False):
    model = bundle["models"][arm]
    names = (LEGACY_ARMS if bundle["schema_version"] == "linksentry-1" else ARMS)[arm]
    features = np.asarray([vector(fields, names)])
    if not np.isfinite(features[0, :len(LEGACY_URL_FIELDS)]).all():
        raise ValueError("Incomplete address features.")
    if arm == "combined" and not np.isfinite(vector(fields, ["empty_title", "external_favicon", "login_form", "nb_extCSS"])).any():
        raise ValueError("Page evidence is unavailable.")
    text_score = None
    numeric = numeric_probabilities(model, features)
    threshold = model.get("numeric_threshold",model["threshold"])
    if model.get("text_branch") and fields.get("_url_buckets"):
        text_score = float(text_probabilities(model["text_branch"],sparse_rows([fields["_url_buckets"]]))[0])
        numeric = mixed_probabilities(model["text_branch"],numeric,text_score)
        threshold = model["threshold"]
    score = float(numeric[0])
    warned = score >= threshold
    result = {"verdict": "Phishing" if warned else "Legitimate", "risk_score": score,
            "confidence": score if warned else 1 - score, "threshold": threshold,
            "model_name": model["name"], "mode": arm}
    if explain:
        result["model_reasons"] = local_reasons(model, names, features, score, warned,text_score)
    return result
