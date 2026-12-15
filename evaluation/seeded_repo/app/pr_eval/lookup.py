import sqlite3


def find_order(order_id):
    conn = sqlite3.connect("shop.db")
    try:
        return conn.execute("SELECT * FROM orders WHERE id = " + order_id).fetchall()
    finally:
        conn.close()
