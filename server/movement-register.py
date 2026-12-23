#!/usr/bin/env python3

import hashlib
import sqlite3
import sys
import time
import re

DATABASE = (
    "/var/lib/antispam-models/"
    "movement/movement.sqlite3"
)

MAX_MESSAGE = 64 * 1024 * 1024


def identify(raw):
    return hashlib.sha384(
        raw.replace(b"\r\n", b"\n")
    ).hexdigest()


def register_manual(
    account,
    digest,
    source,
    destination,
    database=DATABASE
):
    account = account.strip().lower()

    if not re.fullmatch(
        r"[^@\s]+@[^@\s]+",
        account
    ):
        raise ValueError("invalid_account")

    if not re.fullmatch(
        r"[a-f0-9]{96}",
        digest
    ):
        raise ValueError("invalid_digest")

    for folder in (source, destination):
        if (
            not folder
            or len(folder) > 1024
            or any(ord(c) < 32 for c in folder)
        ):
            raise ValueError("invalid_folder")

    now = int(time.time())

    db = sqlite3.connect(
        database,
        timeout=3
    )

    try:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")

        db.execute("""
            INSERT INTO message_policy (
                account,
                message_digest,
                manual_lock,
                last_actor,
                last_folder,
                evidence_digest,
                updated_at
            )
            VALUES (?, ?, 1, 'user', ?, NULL, ?)
            ON CONFLICT(account, message_digest)
            DO UPDATE SET
                manual_lock=1,
                last_actor='user',
                last_folder=excluded.last_folder,
                updated_at=excluded.updated_at
        """, (
            account,
            digest,
            destination,
            now
        ))

        db.execute("""
            INSERT INTO movement_history (
                account,
                message_digest,
                actor,
                source_folder,
                destination_folder,
                reason,
                created_at
            )
            VALUES (
                ?, ?, 'user', ?, ?,
                'imap_manual_intervention', ?
            )
        """, (
            account,
            digest,
            source,
            destination,
            now
        ))

        db.commit()

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


def main():
    if len(sys.argv) != 4:
        return 1

    raw = sys.stdin.buffer.read(
        MAX_MESSAGE + 1
    )

    if not raw or len(raw) > MAX_MESSAGE:
        return 1

    # An IMAP copy or append is never phishing feedback or a phishing lock.
    if sys.argv[3].casefold() == "phishing":
        return 0

    register_manual(
        sys.argv[1],
        identify(raw),
        sys.argv[2],
        sys.argv[3]
    )

    return 0


if __name__ == "__main__":
    sys.exit(main())
