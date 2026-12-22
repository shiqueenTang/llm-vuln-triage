"""Imports of stock snapshots and settings."""
import json
import pickle

import yaml


def load_snapshot(raw_bytes):
    """Load a stock snapshot uploaded by a user."""
    return pickle.loads(raw_bytes)


def parse_config(text):
    """Parse warehouse settings uploaded as YAML."""
    return yaml.load(text, Loader=yaml.FullLoader)


def parse_defaults(path):
    """Read bundled default settings with the safe loader."""
    with open(path) as fh:
        return yaml.safe_load(fh)


def parse_json(text):
    return json.loads(text)
