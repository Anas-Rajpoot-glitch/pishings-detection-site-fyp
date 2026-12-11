"""Bounded, local URL character features. Query values never enter the representation."""
import re
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.utils import murmurhash3_32


SIZE = 1 << 16
SEGMENT = re.compile(r"[A-Za-z0-9]+")
OPAQUE = re.compile(r"(?=[0-9a-z]{18,}$)(?=.*[a-z])(?=.*[0-9])[a-z0-9]+", re.I)


def buckets(host, path):
    # Ignore query strings, fragments and credentials. Collapse token-like path IDs.
    words = [word.lower() for word in SEGMENT.findall(path[:400])]
    words = ["id" if OPAQUE.fullmatch(word) or (len(word)>8 and word.isdigit()) else word for word in words]
    features = set()
    for prefix, text in [("h", host[:254].lower()), ("p", "/".join(words)[:350])]:
        text = "^" + text + "$"
        for width in (3, 4, 5):
            features.update(prefix + text[i:i+width] for i in range(len(text)-width+1))
    return sorted({murmurhash3_32(s, seed=714, positive=True) % SIZE for s in features})


def sparse_rows(rows):
    indptr = [0]
    indices, values = [], []
    for row in rows:
        valid = sorted({i for i in (row or []) if type(i) is int and 0 <= i < SIZE})
        indices.extend(valid)
        if valid:
            values.extend([1 / np.sqrt(len(valid))] * len(valid))
        indptr.append(len(indices))
    return csr_matrix((np.asarray(values, dtype=np.float32), np.array(indices, dtype=np.int32),
                       np.array(indptr, dtype=np.int32)), shape=(len(rows), SIZE))
