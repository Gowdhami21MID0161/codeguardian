import sqlite3


def find_customer(customer_id: int) -> list[tuple]:
    conn = sqlite3.connect("shop.db")
    try:
        return conn.execute("SELECT id, name FROM customers WHERE id = ?", (customer_id,)).fetchall()
    finally:
        conn.close()
