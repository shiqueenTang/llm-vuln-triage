"""Stockroom web routes.

Deliberately vulnerable scan target for llm-vuln-triage. Never deploy or serve it.
"""
from flask import (
    Flask,
    abort,
    jsonify,
    make_response,
    redirect,
    render_template_string,
    request,
    send_file,
    session,
)

from . import auth, cache, db, files, integrations, jobs, legacy_import, notes, serialization
from .config import Config

app = Flask(__name__)
app.config.from_object(Config)


def require_login():
    if "user" not in session:
        abort(401)


@app.route("/items")
def list_items():
    require_login()
    category = request.args.get("category", "")
    sort = request.args.get("sort", "name")
    body = jsonify(db.find_items(category, sort))
    body.headers["ETag"] = cache.etag_for(body.get_data())
    return body


@app.route("/items/<int:item_id>")
def get_item(item_id):
    require_login()
    return jsonify(db.get_item(item_id))


@app.route("/search")
def search():
    q = request.args.get("q", "")
    rows = db.search_items(q)
    page = "<h1>Results for " + q + "</h1>{% for r in rows %}<li>{{ r.name }}</li>{% endfor %}"
    return render_template_string(page, rows=rows)


@app.route("/supplier")
def supplier_items():
    require_login()
    return jsonify(db.items_by_supplier(request.args.get("name", "")))


@app.route("/low-stock")
def low_stock():
    require_login()
    return jsonify(db.low_stock(request.args.get("threshold", "5")))


@app.route("/greet")
def greet():
    name = request.args.get("name", "guest")
    return make_response("<p>Hello " + name + "</p>")


@app.route("/next")
def next_page():
    target = request.args.get("url", "/")
    return redirect(target)


@app.route("/download")
def download():
    require_login()
    name = request.args.get("file", "")
    return send_file(files.report_path(name))


@app.route("/export/<name>")
def export(name):
    require_login()
    try:
        return send_file(files.safe_report_path(name))
    except ValueError:
        abort(404)


@app.route("/reports/<name>/archive", methods=["POST"])
def archive(name):
    require_login()
    jobs.archive_report(name)
    return "", 204


@app.route("/ping")
def ping():
    require_login()
    host = request.args.get("host", "127.0.0.1")
    return jobs.ping_host(host)


@app.route("/status")
def status():
    require_login()
    return jsonify(disk=jobs.disk_usage(), metrics=integrations.check_internal_health())


@app.route("/fetch-preview")
def fetch_preview():
    url = request.args.get("url", "")
    return integrations.fetch_preview(url)


@app.route("/dns")
def dns():
    require_login()
    return jobs.lookup_dns(request.args.get("domain", ""))


@app.route("/calc")
def calc():
    require_login()
    expr = request.args.get("expr", "0")
    return str(eval(expr))


@app.route("/import", methods=["POST"])
def import_snapshot():
    require_login()
    data = serialization.load_snapshot(request.get_data())
    return jsonify(count=len(data))


@app.route("/import-config", methods=["POST"])
def import_config():
    require_login()
    cfg = serialization.parse_config(request.get_data(as_text=True))
    return jsonify(keys=sorted(cfg))


@app.route("/import-xml", methods=["POST"])
def import_xml():
    require_login()
    rows = legacy_import.parse_uploaded_xml(request.get_data())
    return jsonify(count=len(rows))


@app.route("/upload", methods=["POST"])
def upload():
    require_login()
    path = files.save_upload(request.files["file"])
    return jsonify(saved=path)


@app.route("/notes", methods=["POST"])
def add_note():
    require_login()
    payload = request.get_json()
    return notes.render_note(payload["html"], payload.get("links", ""))


@app.route("/login", methods=["POST"])
def login():
    form = request.form
    if auth.check_password(form["username"], form["password"]):
        session["user"] = form["username"]
        return redirect("/items")
    abort(403)


@app.route("/api/admin/reindex", methods=["POST"])
def reindex():
    if not auth.check_api_token(request.headers.get("X-Api-Token", "")):
        abort(403)
    return "", 202


@app.after_request
def set_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


if __name__ == "__main__":
    raise SystemExit("Deliberately vulnerable. Scan it, do not run it.")
