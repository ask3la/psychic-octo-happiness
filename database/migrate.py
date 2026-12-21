"""Versioned, additive SQLite migrations for the CoStor lab."""

import argparse
from contextlib import closing
import hashlib
from pathlib import Path
import re
import sqlite3
import tempfile

ROOT = Path(__file__).resolve().parent
CREATE = re.compile(r"CREATE\s+(?:TABLE\s+\w+\s*\(|(?:UNIQUE\s+)?INDEX\s+\w+\s+ON\s+\w+\s*\()", re.I)
ADDITIVE = re.compile(
    r"(?:CREATE\s+TABLE\s+\w+\s*\(|ALTER\s+TABLE\s+\w+\s+ADD\s+COLUMN\s+\w+\s+\w+\s*;)",
    re.I,
)


def execute_sql(conn, path, allowed):
    statement = ""
    for line in path.read_text(encoding="utf-8").splitlines(keepends=True):
        statement += line
        if not sqlite3.complete_statement(statement):
            continue
        statement = statement.strip()
        if not allowed.match(statement):
            raise ValueError(f"{path.name}: SQL action outside the schema policy")
        conn.execute(statement)
        statement = ""
    if statement.strip():
        raise ValueError(f"{path.name}: incomplete SQL statement")


def schema(conn):
    rows = conn.execute(
        """SELECT sql FROM sqlite_master
           WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'
           ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 ELSE 2 END, name"""
    ).fetchall()
    return "".join(row[0].strip().rstrip(";") + ";\n" for row in rows)


def fingerprint(conn):
    return hashlib.sha256(schema(conn).encode("utf-8")).hexdigest()


def migrate(path, expected=None):
    scripts = sorted((ROOT / "migrations").glob("*.sql"))
    ids = [file.name.split("_", 1)[0] for file in scripts]
    if not ids or ids != [f"{i:03d}" for i in range(1, len(ids) + 1)]:
        raise ValueError("Migrations must start at 001 and have unique consecutive IDs")
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=30)) as conn, conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")
        if not schema(conn):
            execute_sql(conn, ROOT / "schema" / "baseline.sql", CREATE)
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "version INTEGER PRIMARY KEY, sha256 TEXT NOT NULL)"
        )
        applied = dict(conn.execute("SELECT version, sha256 FROM schema_migrations"))
        if sorted(applied) != list(range(1, len(applied) + 1)) or len(applied) > len(scripts):
            raise ValueError("Unexpected migration history")
        for version, file in enumerate(scripts, 1):
            checksum = hashlib.sha256(file.read_text(encoding="utf-8").encode("utf-8")).hexdigest()
            if version in applied:
                if applied[version] != checksum:
                    raise ValueError(f"Applied migration {version:03d} was changed")
                continue
            execute_sql(conn, file, ADDITIVE)
            conn.execute("INSERT INTO schema_migrations VALUES (?, ?)", (version, checksum))
        if conn.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("Foreign key violations after migration")
        digest = fingerprint(conn)
        if expected is not None and digest != expected:
            raise ValueError(f"Schema mismatch. Expected {expected}, got {digest}")
        return digest


def open_existing(path):
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)


def backup(source, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    target.touch(mode=0o600, exist_ok=False)
    try:
        with closing(open_existing(source)) as src, closing(sqlite3.connect(target)) as dst:
            src.backup(dst)
            integrity(dst)
    except Exception:
        target.unlink()
        raise


def integrity(conn):
    if conn.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise ValueError("SQLite integrity check failed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("apply", "digest", "export", "gate", "backup", "verify"))
    parser.add_argument("--db", type=Path, default=Path("/data/central/app.db"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--expect")
    args = parser.parse_args()
    if args.action == "apply":
        print(migrate(args.db, args.expect))
    elif args.action == "backup":
        if args.output is None:
            parser.error("backup requires --output")
        backup(args.db, args.output)
        print(f"SQLite backup verified: {args.output}")
    elif args.action == "gate":
        with tempfile.TemporaryDirectory() as directory:
            result = Path(directory) / "reference.db"
            digest = migrate(result)
            current = ROOT / "schema" / "current.sql"
            with closing(sqlite3.connect(":memory:")) as declared:
                execute_sql(declared, current, CREATE)
                if fingerprint(declared) != digest:
                    raise ValueError("current.sql differs from baseline plus migrations")
            print(digest)
    else:
        with closing(open_existing(args.db)) as conn:
            if args.action == "export":
                print(schema(conn), end="")
            elif args.action == "digest":
                print(fingerprint(conn))
            else:
                integrity(conn)
                print("integrity_check: ok")


if __name__ == "__main__":
    main()
