"""Inspect or claim one pending admin training request from the trusted runner."""
import sys
from app.storage import database, database_url


def main():
    if not database_url():
        raise SystemExit("Configure the production database for the training runner.")
    with database() as db:
        row = db.execute("SELECT id FROM jobs WHERE status='queued' ORDER BY started LIMIT 1").fetchone()
    if sys.argv[1:] == ["--pending"]:
        print("true" if row else "false")
    elif not sys.argv[1:] and row:
        from app.jobs import run
        run(row[0])
        with database() as db:
            status = db.execute("SELECT status FROM jobs WHERE id=?", (row[0],)).fetchone()
        if status[0] != "succeeded":
            raise SystemExit("Training did not finish successfully. See the administrator dashboard.")


if __name__ == "__main__":
    main()
