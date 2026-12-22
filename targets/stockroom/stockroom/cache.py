"""Response cache and ETags."""
import hashlib
import pickle
import random

CACHE_FILE = "/opt/stockroom/share/category_tree.pkl"


def etag_for(body):
    """ETag for a response body. Only used for HTTP caching, not security."""
    return hashlib.md5(body).hexdigest()


def cache_key(*parts):
    return hashlib.sha1("|".join(parts).encode()).hexdigest()


def load_category_tree():
    """Category tree pickled at build time and shipped read-only with the package."""
    with open(CACHE_FILE, "rb") as fh:
        return pickle.load(fh)


def tip_of_the_day(tips):
    return random.choice(tips)
