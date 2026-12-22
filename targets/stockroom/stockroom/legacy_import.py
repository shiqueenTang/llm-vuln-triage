"""Nightly import from the old system.

The old system writes snapshot files into INCOMING_DIR. Only the import
service account can write there (see README).
"""
import os
import xml.etree.ElementTree as ET

INCOMING_DIR = "/var/lib/stockroom/incoming"


def parse_snapshot_xml(name):
    """Parse an XML stock snapshot written by the old system."""
    tree = ET.parse(os.path.join(INCOMING_DIR, name))
    return [(e.get("sku"), int(e.get("qty"))) for e in tree.getroot().iter("item")]


def parse_uploaded_xml(raw):
    """Parse an XML stock list uploaded through the web form."""
    root = ET.fromstring(raw)
    return [(e.get("sku"), int(e.get("qty"))) for e in root.iter("item")]
