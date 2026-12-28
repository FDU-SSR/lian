"""A small request-to-database data-flow example. Run with Python 3.10+."""

import sqlite3


def require_username(username: str) -> str:
    if not username:
        raise ValueError("A username is required")
    return username


def insert_user(db: sqlite3.Connection, username: str) -> None:
    db.execute("INSERT INTO users (username) VALUES (?)", (username,))


def handle_create_user(db: sqlite3.Connection, request: dict[str, str]) -> None:
    requested_username = request["username"]
    username = require_username(requested_username)
    insert_user(db, username)


def handle_demo_user(db: sqlite3.Connection, request: dict[str, str]) -> None:
    requested_username = request["username"]
    username = require_username(requested_username)
    username = "guest"
    insert_user(db, username)


def main() -> None:
    db = sqlite3.connect(":memory:")
    try:
        db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL)")
        handle_create_user(db, {"username": "alice"})
        handle_demo_user(db, {"username": "bob"})
        usernames = db.execute("SELECT username FROM users ORDER BY id").fetchall()
        for username, in usernames:
            print(username)
    finally:
        db.close()


if __name__ == "__main__":
    main()
