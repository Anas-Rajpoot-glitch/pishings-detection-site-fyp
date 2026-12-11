"""Durable, private files for administrator-trained releases on Supabase."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from app.storage import database, database_url, release_dir

FILES = ("manifest.json", "model.joblib", "families.joblib")


def persist(db, identifier, folder):
    if database_url():
        for name in FILES:
            db.execute("INSERT INTO release_files(release_id,name,content) VALUES(?,?,?)",
                       (identifier, name, (folder/name).read_bytes()))


def restore(identifier):
    folder = release_dir(identifier)
    if identifier in {"initial","enhanced"} or not database_url() or folder.is_dir():
        return folder
    with database() as db:
        rows = db.execute("SELECT name,content FROM release_files WHERE release_id=?", (identifier,)).fetchall()
    if {r["name"] for r in rows} != set(FILES):
        raise ValueError("The stored release is incomplete.")
    folder.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as tmp:
        draft = Path(tmp)/"release"
        draft.mkdir()
        for row in rows:
            (draft/row["name"]).write_bytes(row["content"])
        try:
            os.rename(draft, folder)
        except OSError:
            if not folder.is_dir():
                raise
    return folder
