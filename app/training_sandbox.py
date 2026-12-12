"""Run an isolated first-party training job. Database access stays in the API."""
import json
import os
import re
import secrets
import tempfile
import time
from datetime import timedelta
from pathlib import Path

from app.release_files import FILES, persist
from app.storage import database, digest, stamp
from ml.engine import load_release

LIMIT = timedelta(minutes=40)
OUTPUT = "/tmp/linksentry-candidate"


def launch(identifier):
    from vercel.sandbox import GitSource
    from vercel.sandbox.sync import create_sandbox
    revision = os.environ.get("VERCEL_GIT_COMMIT_SHA", "")
    hostname = os.environ.get("VERCEL_PROJECT_PRODUCTION_URL", "")
    if not re.fullmatch(r"[0-9a-f]{40}", revision) or not re.fullmatch(r"[a-z0-9.-]+", hostname):
        raise RuntimeError("Deploy the production branch from Git before training.")
    token = secrets.token_urlsafe(32)
    with database() as db:
        rows = db.execute("SELECT features,group_name,status,review_time,url_hash FROM reviewed_training_inputs ORDER BY id").fetchall()
        examples = [{"url_features": json.loads(r["features"]), "group_id": digest(r["group_name"]),
                     "label": int(r["status"] == "phishing"), "record_id": r["url_hash"],
                     "observed_at": r["review_time"]} for r in rows]
        db.execute("INSERT INTO sandbox_jobs VALUES(?,?)", (identifier,digest(token)))
    source = GitSource(url="https://github.com/Anas-Rajpoot-glitch/pishings-detection-site-fyp.git",revision=revision)
    box = create_sandbox(name="linksentry-"+identifier, source=source, persistent=False,
                         image="vercel/sandbox/python:al-3.13.1", execution_time_limit=LIMIT)
    try:
        checkout = "/pishings-detection-site-fyp"
        head = box.run_command("git", ["rev-parse", "HEAD"], cwd=checkout, capture_output=True, check=True)
        if head.stdout.decode().strip() != revision:
            raise RuntimeError("Sandbox checkout does not match the deployed commit.")
        box.fs.write_text("/tmp/reviews.json", json.dumps(examples), mode=0o600)
        with database() as db:
            db.execute("UPDATE jobs SET status='running',detail='Training on Vercel' WHERE id=?",(identifier,))
        box.create_command("python3", ["-m","app.sandbox_worker"], cwd=checkout,
                           env={"JOB_CALLBACK":"https://"+hostname+"/api/training-result/"+identifier,
                                "JOB_RECEIPT":token,"PYTHONUNBUFFERED":"1"})
    except Exception:
        box.stop()
        raise


def finish(identifier, receipt, success):
    from vercel.sandbox.sync import get_sandbox
    if not re.fullmatch(r"[0-9a-f]{16}",identifier):
        raise PermissionError
    with database() as db:
        row = db.execute("SELECT s.receipt,j.status FROM sandbox_jobs s JOIN jobs j ON j.id=s.job_id WHERE s.job_id=?",(identifier,)).fetchone()
        if not row or not secrets.compare_digest(row["receipt"],digest(receipt)):
            raise PermissionError
        if row["status"] in {"failed","succeeded"}:
            return
    box = get_sandbox(name="linksentry-"+identifier)
    if success:
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            for name in FILES:
                (folder/name).write_bytes(box.fs.read_bytes(OUTPUT+"/"+name))
            # Only the pinned first-party trainer can write inside this named sandbox.
            load_release(folder)
            metrics = box.fs.read_text(OUTPUT+"/metrics.json")
            json.loads(metrics)
            with database() as db:
                changed = db.execute("UPDATE jobs SET status='succeeded',detail='Candidate evaluated and ready for approval' WHERE id=? AND status='running'",(identifier,))
                if changed.rowcount:
                    db.execute("INSERT INTO releases VALUES(?,?, 'candidate',?,0)",(identifier,stamp(),metrics))
                    persist(db,identifier,folder)
    else:
        with database() as db:
            db.execute("UPDATE jobs SET status='failed',detail='The sandbox training command failed.' WHERE id=? AND status='running'",(identifier,))
    box.stop()


def expire_jobs(db):
    db.execute("""UPDATE jobs SET status='failed',detail='The hosted training time limit expired.'
                  WHERE status IN ('queued','running') AND started<?""",
               (time.time()-LIMIT.total_seconds()-180,))
