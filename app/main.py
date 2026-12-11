import asyncio
import io
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import time
import threading
import zipfile
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app import service
from ml.url_intelligence import intelligence, lookup
from app.network import InputError, public_url
from app.storage import ROOT,database,database_url,digest,initialize,password_hash,release_dir,stamp,state,verify_password

_schema_lock = threading.Lock()
_schema_ready = False

def ensure_cloud_storage():
    global _schema_ready
    with _schema_lock:
        if not _schema_ready:
            initialize()
            _schema_ready = True

@asynccontextmanager
async def lifespan(app):
    if not os.environ.get("VERCEL"):
        initialize()
    try:
        if not os.environ.get("VERCEL"):
            await asyncio.to_thread(service.active_release)
    except (RuntimeError,ValueError,FileNotFoundError):
        pass
    await service.start_workers()
    try:
        yield
    finally:
        await service.close_workers()

app=FastAPI(title="LinkSentry",docs_url=None,redoc_url=None,openapi_url=None,lifespan=lifespan)
hosts=os.environ.get("LINKSENTRY_HOSTS","localhost,127.0.0.1,[::1],testserver").split(",")
hosts.extend(os.environ[key] for key in ("VERCEL_URL","VERCEL_PROJECT_PRODUCTION_URL","VERCEL_BRANCH_URL") if os.environ.get(key))
app.add_middleware(TrustedHostMiddleware,allowed_hosts=[s.strip() for s in hosts])
calls=OrderedDict()

def limit(request,action,count,seconds):
    key=(request.client.host if request.client else "local",action)
    q=calls.setdefault(key,deque());calls.move_to_end(key)
    if len(calls)>4096:
        calls.popitem(last=False)
    now=time.monotonic()
    while q and q[0]<=now-seconds:
        q.popleft()
    if len(q)>=count:
        raise HTTPException(429,"Too many requests. Please try again shortly.")
    q.append(now)

@app.middleware("http")
async def browser_policy(request:Request,call_next):
    origin=request.headers.get("origin","")
    extension=bool(re.fullmatch(r"chrome-extension://[a-p]{32}",origin))
    ext_scan=extension and request.url.path=="/api/scans"
    if request.method=="OPTIONS" and ext_scan:
        return Response(status_code=204,headers={"Access-Control-Allow-Origin":origin,
            "Access-Control-Allow-Methods":"POST","Access-Control-Allow-Headers":"Content-Type, X-Requested-With","Vary":"Origin"})
    if request.method not in {"GET","HEAD","OPTIONS"}:
        expected_origin = ("https://"+request.url.netloc if os.environ.get("VERCEL") else str(request.base_url).rstrip("/"))
        if (origin and origin!=expected_origin and not ext_scan) or request.headers.get("x-requested-with")!="LinkSentry":
            return JSONResponse({"detail":"This action must come from the checker."},status_code=403)
    if os.environ.get("VERCEL") and request.url.path.startswith("/api/"):
        if database_url():
            try:
                await asyncio.to_thread(ensure_cloud_storage)
            except Exception:
                return JSONResponse({"ready":False,"storage_ready":False,"detail":"Persistent storage is unavailable."},
                                    status_code=503,headers={"Cache-Control":"no-store"})
        elif request.url.path not in {"/api/status","/api/session","/api/scans"}:
            return JSONResponse({"detail":"Connect Supabase to enable persistent accounts and reports."},
                                status_code=503,headers={"Cache-Control":"no-store"})
    resp=await call_next(request)
    if ext_scan:
        resp.headers["Access-Control-Allow-Origin"]=origin
        resp.headers["Vary"]="Origin"
    resp.headers.update({"X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer",
       "X-Frame-Options":"DENY","Permissions-Policy":"camera=(), microphone=(), geolocation=()",
       "Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"})
    if request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"]="no-store"
    if request.url.scheme=="https":
        resp.headers["Strict-Transport-Security"]="max-age=31536000"
    return resp

def user(request:Request):
    if os.environ.get("VERCEL") and not database_url():
        return None
    cookie=request.cookies.get("ls_session","")
    if not cookie or request.headers.get("origin","").startswith("chrome-extension:"):
        return None
    with database() as db:
        row=db.execute("""SELECT u.id,u.name,u.email,u.role FROM users u JOIN sessions s ON s.user_id=u.id
                      WHERE s.token=? AND s.expires>?""",(digest(cookie),time.time())).fetchone()
    return dict(row) if row else None

def signed(u=Depends(user)):
    if not u: raise HTTPException(401,"Sign in to continue.")
    return u

def admin(u=Depends(signed)):
    if u["role"]!="admin": raise HTTPException(403,"Administrator access is required.")
    return u

class Credentials(BaseModel):
    email:str=Field(min_length=3,max_length=254)
    password:str=Field(min_length=1,max_length=128)

class Registration(Credentials):
    name:str=Field(min_length=1,max_length=80)

class Address(BaseModel):
    url:str=Field(min_length=1,max_length=2048)

class Report(Address):
    reason:str=Field(default="",max_length=700)

class Review(BaseModel):
    decision:str
    note:str=Field(min_length=1,max_length=700)

def set_session(request,response,db,u):
    token=secrets.token_urlsafe(40)
    old=request.cookies.get("ls_session","")
    db.execute("DELETE FROM sessions WHERE token=? OR expires<?",(digest(old),time.time()))
    db.execute("INSERT INTO sessions VALUES(?,?,?)",(digest(token),u["id"],time.time()+86400))
    response.set_cookie("ls_session",token,httponly=True,samesite="strict",max_age=86400,
          secure=request.url.scheme=="https" or os.environ.get("LINKSENTRY_SECURE_COOKIES")=="1")
    return {"user":{k:u[k] for k in ("id","email","name","role")}}

@app.get("/api/session")
def session(u=Depends(user)):
    return {"user":u}

@app.post("/api/auth/register",status_code=201)
async def register(data:Registration,request:Request,response:Response):
    limit(request,"account",15,60)
    email=data.email.strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email) or not data.name.strip():
        raise HTTPException(422,"Enter a name and valid email address.")
    if len(data.password)<8: raise HTTPException(422,"Use a password with at least eight characters.")
    hashed=await asyncio.to_thread(password_hash,data.password)
    with database() as db:
        try:
            db.execute("INSERT INTO users(email,name,password) VALUES(?,?,?)",(email,data.name.strip(),hashed))
        except sqlite3.IntegrityError:
            raise HTTPException(409,"This email address is already registered.")
        u=db.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
        return set_session(request,response,db,u)

@app.post("/api/auth/login")
async def login(data:Credentials,request:Request,response:Response):
    limit(request,"login",25,60)
    with database() as db:
        u=db.execute("SELECT * FROM users WHERE email=?",(data.email.strip().lower(),)).fetchone()
    if not u or not await asyncio.to_thread(verify_password,data.password,u["password"]):
        raise HTTPException(401,"The email or password is incorrect.")
    with database() as db:
        return set_session(request,response,db,u)

@app.post("/api/auth/logout")
def logout(request:Request,response:Response):
    with database() as db:
        db.execute("DELETE FROM sessions WHERE token=?",(digest(request.cookies.get("ls_session","")),))
    response.delete_cookie("ls_session",httponly=True,samesite="strict")
    return {"user":None}

@app.get("/api/status")
def status():
    try:
        identifier,_=service.active_release()
        return {"ready":True,"model_version":identifier,"url_model_version":intelligence()[3],
                "storage_ready":bool(database_url()) or not os.environ.get("VERCEL")}
    except (RuntimeError,ValueError,OSError):
        return {"ready":False,"model_version":None}

@app.exception_handler(InputError)
async def invalid(request,exc):
    return JSONResponse({"detail":str(exc)},status_code=422)

@app.post("/api/scans")
async def scan(data:Address,request:Request,u=Depends(user)):
    limit(request,"scan",120,60)
    try:
        result,_,_=await service.scan(data.url)
    except (RuntimeError,OSError) as exc:
        raise HTTPException(503,"The detection service is temporarily unavailable.") from exc
    if u:
        with database() as db:
            db.execute("INSERT INTO scans VALUES(?,?,?,?,?)",(result["id"],u["id"],result["host"],result["created_at"],json.dumps(result)))
    return result

@app.get("/api/history")
def history(u=Depends(signed),offset:int=0):
    with database() as db:
        rows=db.execute("SELECT payload FROM scans WHERE user_id=? ORDER BY created_at DESC LIMIT 100 OFFSET ?",(u["id"],max(0,offset))).fetchall()
    return {"items":[json.loads(row[0]) for row in rows]}

@app.post("/api/reports",status_code=201)
async def report(data:Report,request:Request,u=Depends(user)):
    limit(request,"report",12,60)
    url=public_url(data.url)
    p=urlsplit(url)
    fields=service.lexical(url)
    known,_ = await asyncio.to_thread(lookup,url)
    if not known:
        page,_=await service.evidence(url)
        if page: fields.update(page)
    rid=secrets.token_hex(8)
    with database() as db:
        db.execute("""INSERT INTO reports(id,user_id,host,display_url,url_hash,reason,created_at,features,group_name)
               VALUES(?,?,?,?,?,?,?,?,?)""",(rid,u["id"] if u else None,p.hostname,urlunsplit((p.scheme,p.netloc,p.path,"","")),
               digest(url),data.reason.strip(),stamp(),json.dumps(fields),service.registered_domain(p.hostname)))
    return {"id":rid,"status":"pending"}

@app.get("/api/admin/overview")
def overview(u=Depends(admin)):
    with database() as db:
        if os.environ.get("VERCEL"):
            from app.training_sandbox import expire_jobs
            expire_jobs(db)
        reports=[dict(r) for r in db.execute("SELECT id,host,display_url,reason,status,created_at,review_note FROM reports ORDER BY created_at DESC LIMIT 250")]
        releases=[dict(r) for r in db.execute("SELECT * FROM releases ORDER BY created_at DESC")]
        jobs=[dict(r) for r in db.execute("SELECT id,status,detail,created_at FROM jobs ORDER BY created_at DESC LIMIT 50")]
    for item in releases:
        item["metrics"]=json.loads(item["metrics"]);item["active"]=bool(item["active"])
    return {"reports":reports,"releases":releases,"jobs":jobs}

@app.patch("/api/admin/reports/{identifier}")
def review(identifier:str,data:Review,u=Depends(admin)):
    if data.decision not in {"phishing","legitimate","dismissed"} or not data.note.strip():
        raise HTTPException(422,"Choose a review decision and explain the supporting evidence.")
    with database() as db:
        changed=db.execute("UPDATE reports SET status=?,review_note=?,reviewer=?,review_time=? WHERE id=? AND status='pending'",
                     (data.decision,data.note.strip(),u["id"],stamp(),identifier)).rowcount
        if not changed: raise HTTPException(409,"The report is unavailable or already reviewed.")
    return {"id":identifier,"status":data.decision}

@app.post("/api/admin/training",status_code=202)
def train(u=Depends(admin)):
    identifier=secrets.token_hex(8)
    with database() as db:
        if os.environ.get("VERCEL"):
            from app.training_sandbox import expire_jobs
            expire_jobs(db)
        try:
            db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?)",(identifier,stamp(),"queued","Waiting to train",u["id"],time.time()))
        except sqlite3.IntegrityError:
            raise HTTPException(409,"Another training job is already in progress.")
    if os.environ.get("VERCEL"):
        from app.training_sandbox import launch
        try:
            launch(identifier)
        except Exception as exc:
            import logging
            logging.getLogger(__name__).error("Sandbox launch failed (%s)",type(exc).__name__)
            with database() as db:
                db.execute("UPDATE jobs SET status='failed',detail='The hosted training worker failed to start.' WHERE id=? AND status IN ('queued','running')",(identifier,))
            raise HTTPException(503,"Unable to start the hosted training worker.") from None
        return {"id":identifier,"status":"queued"}
    try:
        subprocess.Popen([sys.executable,"-m","app.jobs",identifier],cwd=ROOT,
            stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    except OSError:
        with database() as db: db.execute("UPDATE jobs SET status='failed',detail='Could not start training' WHERE id=?",(identifier,))
        raise HTTPException(503,"Unable to start the training process.")
    return {"id":identifier,"status":"queued"}

class TrainingResult(BaseModel):
    success: bool

@app.post("/api/training-result/{identifier}")
def training_result(identifier:str,data:TrainingResult,request:Request):
    auth=request.headers.get("authorization","")
    if not os.environ.get("VERCEL") or not auth.startswith("Bearer ") or len(auth)>180:
        raise HTTPException(403,"Invalid job receipt.")
    from app.training_sandbox import finish
    try:
        finish(identifier,auth[7:],data.success)
    except PermissionError:
        raise HTTPException(403,"Invalid job receipt.") from None
    return {"received":True}

@app.post("/api/admin/releases/{identifier}/activate")
def activate(identifier:str,u=Depends(admin)):
    with database() as db:
        row=db.execute("SELECT * FROM releases WHERE id=?",(identifier,)).fetchone()
    if not row: raise HTTPException(404,"Release not found.")
    try:
        service.release.cache_clear()
        service.release(identifier)
    except (ValueError,OSError,RuntimeError):
        raise HTTPException(409,"This release failed validation.")
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("UPDATE releases SET active=0 WHERE active=1")
        db.execute("UPDATE releases SET active=1,status='approved' WHERE id=?",(identifier,))
        db.execute("INSERT INTO activations(release_id,actor,created_at) VALUES(?,?,?)",(identifier,u["id"],stamp()))
    return {"id":identifier,"active":True}

@app.get("/extension.zip")
def extension():
    output=io.BytesIO()
    with zipfile.ZipFile(output,"w",zipfile.ZIP_DEFLATED) as z:
        for path in sorted((ROOT/"extension").glob("*")):
            if path.is_file(): z.write(path,path.name)
    return Response(output.getvalue(),media_type="application/zip",headers={"Content-Disposition":'attachment; filename="LinkSentry-extension.zip"'})

app.mount("/assets",StaticFiles(directory=ROOT/"web"),name="assets")

@app.get("/")
def home():
    return FileResponse(ROOT/"web/index.html")
