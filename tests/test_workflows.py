import asyncio
import io
import gzip
import time
import zipfile
import os
from urllib.parse import urlsplit
import httpx
import pytest
from app import service
from app.collector import page_fields
from app.main import app
from app.network import InputError, Unavailable, public_url, read_body
from app.storage import database, initialize, password_hash

HEADERS={"X-Requested-With":"LinkSentry"}
HTML='<html><title>Library</title><form action="https://example.net/search"></form><iframe></iframe></html>'

@pytest.mark.parametrize("url",["file:///book","http://localhost/","http://127.0.0.1","http://[::1]","https://user:pass@example.org/","http://example.org:9100"])
def test_public_address_validation(url):
    with pytest.raises(InputError):
        public_url(url)

def test_evidence():
    fields=page_fields(HTML,"https://example.org/")
    assert fields["external_form"]==1 and fields["iframe_count"]==1 and fields["empty_title"]==0

def test_compressed_page_budget():
    class Response(io.BytesIO):
        def getheader(self, name, default):
            return "gzip"

    with Response(gzip.compress(HTML.encode())) as response:
        assert read_body(response, 1024)==HTML.encode()
    with Response(gzip.compress(b"a"*1025)) as response, pytest.raises(Unavailable, match="size limit"):
        read_body(response, 1024)
    with Response(b"invalid") as response, pytest.raises(Unavailable, match="compressed"):
        read_body(response, 1024)

def test_service_workflows(tmp_path,monkeypatch):
    monkeypatch.setenv("LINKSENTRY_STATE",str(tmp_path))
    initialize()
    async def fixture_evidence(url):
        if urlsplit(url).path=="/slow":
            return None,"The website did not respond in time."
        return {**page_fields(HTML,url),"domain_age":None,"dns_resolved":1},None
    monkeypatch.setattr(service,"evidence",fixture_evidence)
    with database() as db:
        db.execute("INSERT INTO users(email,name,password,role) VALUES(?,?,?,'admin')",("review@example.org","Reviewer",password_hash("review-pass-123")))
    async def exercise():
        transport=httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport,base_url="http://testserver",headers=HEADERS) as client:
            assert (await client.get("/")).status_code==200
            assert (await client.get("/api/status")).json()["ready"]
            assert (await client.get("/api/history")).status_code==401
            async def post(path,body):
                return await client.post("/api/"+path,json=body)
            async def register(email):
                return await post("auth/register",{"name":"Test user","email":email,"password":"example-password"})
            assert (await register("one@example.org")).status_code==201
            assert (await post("scans",{"url":"missing-scheme"})).status_code==422
            result=(await post("scans",{"url":"https://example.org/books?token=PRIVATE_TEST_VALUE"})).json()
            assert result["status"]=="complete"
            if result["verdict"]=="Inconclusive":
                assert result["confidence"] is None
            else:
                assert 0<=result["confidence"]<=1
            assert result["analysis_mode"]=="combined"
            assert result["model_version"]=="enhanced"
            comparisons=result["model_comparison"]
            assert {m["name"] for m in comparisons}=={"Logistic Regression","Decision Tree","Random Forest","XGBoost","Neural Network"}
            for model in comparisons:
                warned=model["risk_score"]>=model["threshold"]
                assert model["verdict"]==("Phishing" if warned else "Legitimate")
                assert model["confidence"]==pytest.approx(model["risk_score"] if warned else 1-model["risk_score"])
            assert "PRIVATE_TEST_VALUE" not in (await client.get("/api/history")).text
            address=(await post("scans",{"url":"https://example.org/slow"})).json()
            assert address["status"]=="complete" and address["analysis_mode"]=="url_only"
            expected=service.predict(service.active_release()[1],service.lexical("https://example.org/slow"),arm="url_only")
            assert address["risk_score"]==pytest.approx(expected["risk_score"])
            assert address["verdict"]=="Inconclusive" and address["confidence"] is None
            assert address["evidence"]=={} and "time" in address["page_note"]
            assert not address.get("model_comparison")
            history=(await client.get("/api/history")).json()["items"]
            assert len(history)==2 and history[0]["analysis_mode"]=="url_only"
            assert (await client.get("/api/admin/overview")).status_code==403
            receipt=(await post("reports",{"url":"https://example.org/library","reason":"Check the form destination"})).json()["id"]
            old=client.cookies.get("ls_session")
            await post("auth/logout",{})
            assert (await client.get("/api/history",headers={"Cookie":"ls_session="+old})).status_code==401
            assert (await register("two@example.org")).status_code==201
            assert (await client.get("/api/history")).json()["items"]==[]
            assert (await post("auth/login",{"email":"review@example.org","password":"wrong"})).status_code==401
            assert (await post("auth/login",{"email":"review@example.org","password":"review-pass-123"})).status_code==200
            assert (await client.get("/api/admin/overview")).json()["reports"][0]["id"]==receipt
            assert (await client.patch("/api/admin/reports/"+receipt,json={"decision":"legitimate","note":"Controlled test fixture."})).status_code==200
            assert (await client.patch("/api/admin/reports/"+receipt,json={"decision":"phishing","note":"Repeat."})).status_code==409
            assert (await post("admin/releases/initial/activate",{})).status_code==200
            if os.environ.get("LINKSENTRY_TEST_TRAIN")=="1":
                job=(await post("admin/training",{})).json()["id"]
                assert (await post("admin/training",{})).status_code==409
                deadline=time.monotonic()+1000
                while time.monotonic()<deadline:
                    overview=(await client.get("/api/admin/overview")).json()
                    current=next(j for j in overview["jobs"] if j["id"]==job)
                    if current["status"] in ("failed","succeeded"): break
                    await asyncio.sleep(2)
                assert current["status"]=="succeeded",current
                assert (await post(f"admin/releases/{job}/activate",{})).status_code==200
                assert (await client.get("/api/status")).json()["model_version"]==job
                assert (await post("admin/releases/initial/activate",{})).status_code==200
            package=zipfile.ZipFile(io.BytesIO((await client.get("/extension.zip")).content))
            assert {"manifest.json","worker.js","warning.html"}.issubset(package.namelist())
            assert (await client.post("/api/auth/logout",json={},headers={"Origin":"https://example.net"})).status_code==403
    asyncio.run(exercise())
