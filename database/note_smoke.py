"""Check the resource note API from an isolated laboratory backend."""

import argparse
import os

import requests


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write")
    args = parser.parse_args()
    base = "http://127.0.0.1:8000"
    with requests.Session() as session:
        reply = session.post(f"{base}/auth/login", json={
            "username": "admin", "password": os.environ["COSTOR_ADMIN_PASSWORD"],
        }, timeout=15)
        reply.raise_for_status()
        session.headers["Authorization"] = f"Bearer {reply.json()['access_token']}"
        reply = session.get(f"{base}/acl/resources", timeout=15)
        reply.raise_for_status()
        root = next(row for row in reply.json() if row["path"] == "/")
        url = f"{base}/resources/{root['id']}/note"
        if args.write is not None:
            session.put(url, json={"note": args.write}, timeout=15).raise_for_status()
        reply = session.get(url, timeout=15)
        reply.raise_for_status()
        note = reply.json()["note"]
        if args.write is not None and note != args.write:
            raise RuntimeError("The note was not persisted")
        print(f"Resource {root['id']}, HTTP {reply.status_code}")
        print(f"Note: {note!r}")


if __name__ == "__main__":
    main()
