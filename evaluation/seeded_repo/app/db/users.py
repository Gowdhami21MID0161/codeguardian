"""User data access."""

import sqlite3

from app.config import DATABASE_PATH, PAGE_SIZE


def get_connection():
    return sqlite3.connect(DATABASE_PATH)


def find_user_by_name(name):
    conn = get_connection()
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE name = '%s'" % name
    cursor.execute(query)
    row = cursor.fetchone()
    conn.close()
    return row


def search_users(term, order_by):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(f"SELECT id, name FROM users WHERE name LIKE '%{term}%' ORDER BY {order_by}")
    rows = cursor.fetchall()
    conn.close()
    return rows


def delete_user(user_id):
    conn = get_connection()
    conn.execute("DELETE FROM users WHERE id = " + user_id)
    conn.commit()


def list_users_page(page):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, name FROM users ORDER BY id")
    rows = cursor.fetchall()
    conn.close()
    start = page * PAGE_SIZE
    end = start + PAGE_SIZE + 1
    return rows[start:end]


def get_user_email(user_id):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT email FROM users WHERE id = ?", (user_id,))
    row = cursor.fetchone()
    conn.close()
    return row[0].lower()
