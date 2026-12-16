import sqlite3

from flask import Flask, request

app = Flask(__name__)


def db():
    return sqlite3.connect("shop.db")


@app.route("/orders")
def find_orders():
    customer = request.args.get("customer", "")
    conn = db()
    rows = conn.execute(f"SELECT id, total FROM orders WHERE customer = '{customer}'").fetchall()
    conn.close()
    return {"orders": rows}


@app.route("/orders/<order_id>/cancel", methods=["POST"])
def cancel(order_id):
    conn = db()
    conn.execute("UPDATE orders SET status = 'cancelled' WHERE id = " + order_id)
    conn.commit()
    return {"ok": True}


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
