import asyncio
import os
import json
import threading
import secrets
import time
from functools import lru_cache
from urllib.parse import urlsplit

from ml.engine import family_predictions, lexical, load_release, predict, registered_domain
from ml.url_intelligence import SOURCE, URL_WARNING, decision, lookup, url_risk
from app.network import InputError, public_url
from app.storage import ROOT,database,database_url,release_dir,stamp

@lru_cache(maxsize=4)
def release(identifier):
    from app.release_files import restore
    return load_release(restore(identifier))

def active_release():
    if os.environ.get("VERCEL") and not database_url():
        identifier = json.loads((ROOT/"models/default.json").read_text())["release"]
        return identifier,release(identifier)
    with database() as db:
        row=db.execute("SELECT id FROM releases WHERE active=1").fetchone()
    if not row:
        raise RuntimeError("The detection model is unavailable.")
    return row[0],release(row[0])

pool = None
cloud_slots = threading.BoundedSemaphore(4)

async def start_workers():
    global pool
    if os.environ.get("VERCEL"):
        return
    from app.workers import EvidencePool
    pool=EvidencePool()
    await pool.start()

async def close_workers():
    if pool is not None:
        await pool.close()

async def evidence(url):
    if os.environ.get("VERCEL"):
        # The slot belongs to the actual work, even if the HTTP caller times out.
        def inspect():
            from app.collector import inspect_page
            if not cloud_slots.acquire(blocking=False):
                return {"ok":False,"reason":"The scanner is busy. Please retry."}
            try:
                return inspect_page(url)
            finally:
                cloud_slots.release()
        try:
            report = await asyncio.wait_for(asyncio.to_thread(inspect), 2.8)
        except TimeoutError:
            return None,"The website did not supply evidence within the scan deadline."
        if report.get("invalid"):
            raise InputError(report["reason"])
        return report.get("fields"), report.get("reason")
    return await pool.read(url)

def observations(page,host):
    reasons=[]
    if page["external_form"]:
        reasons.append("A form sends information to a different registered domain.")
    if page["empty_title"]:
        reasons.append("The page has no readable title.")
    if page["external_favicon"]:
        reasons.append("The site icon is hosted on a different domain.")
    if page["domain_age"] is not None and page["domain_age"]<90:
        reasons.append("The domain was registered fewer than 90 days ago.")
    if page["popup_reference"]:
        reasons.append("The page source contains a reference to opening a pop-up window.")
    if not reasons:
        if page["form_count"]:
            reasons.append("No external web destination was observed in the page’s forms.")
        else:
            reasons.append("No form was found in the retrieved page.")
        if not page["empty_title"]:
            reasons.append("The page provides a readable title.")
    return reasons[:3]

async def scan(raw):
    start=time.perf_counter()
    url=public_url(raw)
    host=urlsplit(url).hostname
    identifier,model=await asyncio.to_thread(active_release)
    fields=lexical(url)
    matched, source_version = await asyncio.to_thread(lookup, url)
    result={"id":secrets.token_hex(8),"host":host,"created_at":stamp(),"model_version":identifier,
            "url_model_version":source_version,"status":"complete"}
    if matched:
        result.update(analysis_mode="known_url", verdict="Phishing", confidence=None, risk_score=None,
                      source=SOURCE, evidence={}, model_name=None,
                      reasons=["This URL matches an address labeled bad in the Kaggle Phishing Site URLs dataset."],
                      elapsed_ms=round((time.perf_counter()-start)*1000))
        return result,fields,registered_domain(host)
    page,problem=await evidence(url)
    mode = "url_only" if page is None else "combined"
    if page is not None:
        fields.update(page)
    outcome = await asyncio.to_thread(predict, model, fields, arm=mode, explain=True)
    auxiliary = await asyncio.to_thread(url_risk, url)
    verdict = decision(page is not None, outcome, auxiliary)
    result.update(analysis_mode=mode,evidence=page or {},verdict=verdict,model_name=outcome["model_name"],
                  primary_risk_score=outcome["risk_score"],kaggle_url_score=auxiliary,
                  risk_score=outcome["risk_score"],confidence=outcome["confidence"])
    reasons = list(outcome.get("model_reasons", []))
    if verdict == "Inconclusive":
        result["confidence"] = None
        reasons = ["The page could not be inspected, so its legitimacy could not be established."
                   if page is None else "The model scores did not meet the low-risk criteria for a pass."]
    elif auxiliary >= URL_WARNING and outcome["verdict"] != "Phishing":
        result.update(risk_score=auxiliary,confidence=auxiliary,model_name="Kaggle URL classifier")
        reasons = ["The classifier trained on Kaggle URLs found a high-risk address pattern."]
    if page is None:
        result["page_note"] = problem
        reasons = [reason for reason in reasons if "address uses HTTPS" not in reason]
        result["reasons"] = reasons[:2] or ["The address was assessed using its hostname and URL structure."]
    else:
        result["reasons"] = (reasons[:1] + observations(page,host))[:3]
        comparisons = await asyncio.to_thread(family_predictions, release_dir(identifier), fields)
        if comparisons:
            result["model_comparison"] = comparisons
    result["elapsed_ms"]=round((time.perf_counter()-start)*1000)
    return result,fields,registered_domain(host)
