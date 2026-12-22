"""SQLite access for items and users."""
import sqlite3

from flask import current_app, g

SORT_COLUMNS = {
    "name": "name",
    "price": "unit_price",
    "stock": "quantity",
    "updated": "updated_at",
}


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


def find_items(category, sort):
    """List items in a category, sorted by an allowed column."""
    column = SORT_COLUMNS.get(sort, "name")
    query = f"SELECT id, name, unit_price, quantity FROM items WHERE category = ? ORDER BY {column}"
    cur = get_db().execute(query, (category,))
    return [dict(r) for r in cur.fetchall()]


def get_item(item_id):
    cur = get_db().execute("SELECT * FROM items WHERE id = ?", (item_id,))
    row = cur.fetchone()
    return dict(row) if row else None


def search_items(term):
    """Free-text search on item names."""
    db = get_db()
    cur = db.execute("SELECT id, name FROM items WHERE name LIKE '%" + term + "%'")
    return [dict(r) for r in cur.fetchall()]


def items_by_supplier(supplier):
    db = get_db()
    sql = "SELECT id, name FROM items WHERE supplier = '%s'" % supplier
    return [dict(r) for r in db.execute(sql).fetchall()]


def low_stock(threshold):
    """Items below a stock threshold. threshold is cast to int first."""
    limit = int(threshold)
    sql = "SELECT id, name, quantity FROM items WHERE quantity < %d" % limit
    return [dict(r) for r in get_db().execute(sql).fetchall()]


def get_user(username):
    cur = get_db().execute(
        "SELECT id, username, password_hash, role FROM users WHERE username = ?",
        (username,),
    )
    return cur.fetchone()
