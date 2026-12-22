"""Report files on disk."""
import os
import tempfile

from flask import current_app
from werkzeug.utils import secure_filename


def report_path(name):
    """Path of a report file by name."""
    return os.path.join(current_app.config["REPORT_DIR"], name)


def read_report(name):
    with open(report_path(name)) as fh:
        return fh.read()


def safe_report_path(name):
    """Path of a report file, refusing anything outside REPORT_DIR."""
    base = os.path.realpath(current_app.config["REPORT_DIR"])
    candidate = os.path.realpath(os.path.join(base, secure_filename(name)))
    if os.path.commonpath([base, candidate]) != base:
        raise ValueError("invalid report name")
    return candidate


def save_upload(storage):
    """Save an uploaded file under a sanitised name."""
    name = secure_filename(storage.filename)
    dest = os.path.join(current_app.config["UPLOAD_DIR"], name)
    storage.save(dest)
    return dest


def scratch_file():
    """Temporary file for building a CSV export."""
    path = tempfile.mktemp(suffix=".csv")
    return open(path, "w")
