"""Cloud path regressions. Use a dedicated disposable Postgres database for the second test."""
import asyncio
import json
import os
import secrets

import httpx
import pytest

from app import main
from app.release_files import persist, restore
from app.storage import ROOT, database, digest
from ml.engine import load_release

ORIGIN = "https://testserver"
HEADERS = {"Origin": ORIGIN, "X-Requested-With": "LinkSentry"}
KNOWN = "https://smilesvoegol.servebbs.org/voegol.php"


def test_cloud_guest_without_database(monkeypatch):
    monkeypatch.setenv("VERCEL", "1")
    for name in ("POSTGRES_URL", "LINKSENTRY_DATABASE_URL"):
        monkeypatch.delenv(name, raising=False)
    async def check():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app),base_url=ORIGIN) as client:
            status = (await client.get("/api/status")).json()
            assert status["ready"] and not status["storage_ready"]
            result = await client.post("/api/scans", headers=HEADERS, json={"url":KNOWN})
            assert result.json()["analysis_mode"] == "known_url"
            denied = await client.post("/api/scans",headers={**HEADERS,"Origin":"https://other.example"},json={"url":KNOWN})
            assert denied.status_code == 403
            assert (await client.get("/api/history")).status_code == 503
    asyncio.run(check())


@pytest.mark.skipif(not os.getenv("LINKSENTRY_TEST_POSTGRES_URL"),reason="Needs a dedicated test Postgres database")
def test_cloud_persistence(monkeypatch, tmp_path):
    monkeypatch.setenv("LINKSENTRY_DATABASE_URL",os.environ["LINKSENTRY_TEST_POSTGRES_URL"])
    monkeypatch.setenv("LINKSENTRY_STATE",str(tmp_path))
    monkeypatch.setenv("VERCEL","1")
    monkeypatch.setattr(main,"_schema_ready",False)
    account = {"email":secrets.token_hex(8)+"@example.invalid","name":"Storage check","password":secrets.token_hex(16)}
    async def check():
        transport=httpx.ASGITransport(app=main.app)
        async with httpx.AsyncClient(transport=transport,base_url=ORIGIN,headers=HEADERS) as client:
            assert (await client.get("/api/status")).json()["storage_ready"]
            assert (await client.post("/api/auth/register",json=account)).status_code==201
            assert (await client.post("/api/auth/register",json=account)).status_code==409
            result=(await client.post("/api/scans",json={"url":KNOWN})).json()
            assert result["verdict"]=="Phishing"
            report=await client.post("/api/reports",json={"url":KNOWN,"reason":"Cloud storage test"})
            assert report.status_code==201
        # A fresh client and a fresh initialization must read the same private history.
        monkeypatch.setattr(main,"_schema_ready",False)
        async with httpx.AsyncClient(transport=transport,base_url=ORIGIN,headers=HEADERS) as client:
            assert (await client.get("/api/history")).status_code==401
            assert (await client.post("/api/auth/login",json=account)).status_code==200
            assert (await client.get("/api/history")).json()["items"][0]["id"]==result["id"]
            assert (await client.post("/api/auth/logout")).status_code==200
            assert (await client.get("/api/history")).status_code==401
    asyncio.run(check())
    identifier=secrets.token_hex(8)
    source=ROOT/"models/enhanced"
    with database() as db:
        db.execute("INSERT INTO releases VALUES(?,?, 'candidate',?,0)",(identifier,"test","{}"))
        persist(db,identifier,source)
    bundle=load_release(restore(identifier))
    assert bundle["schema_version"]==json.loads((source/"manifest.json").read_text())["schema_version"]
    from app.training_sandbox import finish
    from types import SimpleNamespace
    from pathlib import Path
    job=secrets.token_hex(8)
    receipt=secrets.token_urlsafe(32)
    with database() as db:
        db.execute("INSERT INTO jobs VALUES(?,?, 'running','test',NULL,0)",(job,"test"))
        db.execute("INSERT INTO sandbox_jobs VALUES(?,?)",(job,digest(receipt)))
    with pytest.raises(PermissionError):
        finish(job,"incorrect",True)
    filesystem=SimpleNamespace(read_bytes=lambda p:(source/Path(p).name).read_bytes(),
                               read_text=lambda p:(source/Path(p).name).read_text())
    monkeypatch.setattr("vercel.sandbox.sync.get_sandbox",lambda **kw:SimpleNamespace(fs=filesystem,stop=lambda:None))
    finish(job,receipt,True)
    finish(job,receipt,True)
    assert load_release(restore(job))["schema_version"]==bundle["schema_version"]
