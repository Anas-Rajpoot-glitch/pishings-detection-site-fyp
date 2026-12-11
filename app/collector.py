"""One disposable process handles one address; stdout contains derived evidence only."""
import json
import re
import socket
import ssl
import sys
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import tldextract
from bs4 import BeautifulSoup

from app.network import InputError, Unavailable, public_url, retrieve

suffixes = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
HTML_LIMIT = 1024 * 1024

def domain(host):
    return suffixes(host).top_domain_under_public_suffix or host.lower()

def benchmark_page_fields(soup, html_url):
    """Reproduce the public benchmark's static reference-counting convention.

    These reference flags are used only as numerical model inputs. Security checks
    and user-facing form destinations use parsed, resolved domain identities below.
    """
    host = urlsplit(html_url).hostname.lower()
    label = (suffixes(host).domain or host).lower()
    counts = {name: [0, 0] for name in ("anchor", "resource", "media", "form", "css", "icon")}
    unsafe_anchors = safe_anchors = 0
    has_head = soup.head is not None
    def kind(ref):
        # The source study counts relative references as internal, skips absolute
        # references it identifies as internal, and counts the remaining external
        # absolute references. Keeping its convention avoids a training/serving shift.
        if not ref.startswith("http"):
            return 0
        if host in ref or label in ref or ref.count(".") == 1:
            return None
        return 1
    for tag in soup.find_all(["a", "img", "audio", "embed", "iframe", "link", "script", "form"]):
        name = tag.name
        attr = "href" if name in {"a","link"} else "action" if name=="form" else "src"
        if not tag.has_attr(attr):
            continue
        ref = str(tag.get(attr) or "").strip()
        value = kind(ref)
        if name == "a":
            if value == 1:
                safe_anchors += 1
            elif any(marker in ref.lower() for marker in ("#", "javascript", "mailto")):
                unsafe_anchors += 1
        if value is None:
            continue
        category = ("anchor" if name=="a" else "form" if name=="form" else
                    "resource" if name in {"link","script"} else "media")
        counts[category][value] += 1
        if name == "link":
            rel = {str(r).lower() for r in tag.get("rel", [])}
            counts["css"][value] += int("stylesheet" in rel)
            # In this benchmark each head link also enters the icon inventory;
            # an explicitly marked icon enters it again.
            if has_head:
                counts["icon"][value] += 1 + int(any(r.endswith("icon") for r in rel))
    internals = sum(pair[0] for pair in counts.values())
    externals = sum(pair[1] for pair in counts.values())
    total = internals + externals
    media = counts["media"]
    resources = counts["resource"]
    title = soup.title.get_text(strip=True) if soup.title else ""
    text = soup.get_text()
    mark = re.search("[©™®]", text)
    copyright_flag = 0
    if mark:
        context = text[max(0, mark.start()-50):mark.start()+50].lower()
        copyright_flag = int(label not in context)
    return {
        "nb_hyperlinks":total, "ratio_intHyperlinks":internals/max(1,total),
        "ratio_extHyperlinks":externals/max(1,total),
        "ratio_intMedia":100*media[0]/max(1,sum(media)),
        "ratio_extMedia":100*media[1]/max(1,sum(media)),
        "links_in_tags":100*resources[0]/max(1,sum(resources)),
        "safe_anchor":100*unsafe_anchors/max(1,unsafe_anchors+safe_anchors),
        "domain_in_title":int(label not in title.lower()), "domain_with_copyright":copyright_flag,
    }

def page_fields(html, url):
    soup = BeautifulSoup(html, "html.parser")
    if not soup.find(["html","body","head","title","a","form","p","main"]):
        raise Unavailable("There was too little readable page structure.")
    base = soup.find("base", href=True)
    try:
        root = urljoin(url,base["href"]) if base else url
    except ValueError:
        root = url
    site = domain(urlsplit(url).hostname)
    def external(value):
        try:
            dest = urlsplit(urljoin(root,value))
            return bool(dest.scheme in ("http","https") and dest.hostname and domain(dest.hostname)!=site)
        except ValueError:
            return False
    links = soup.find_all("a", href=True)
    forms = soup.find_all("form")
    actions = [(f.get("action") or "").strip() for f in forms]
    rels = soup.find_all("link", href=True)
    icons = [i for i in rels if "icon" in (x.lower() for x in i.get("rel",[]))]
    css = [i for i in rels if "stylesheet" in (x.lower() for x in i.get("rel",[]))]
    ext_form = any(external(a) for a in actions if a)
    return {
        **benchmark_page_fields(soup,url),
        "empty_title": int(soup.title is None or not soup.title.get_text(strip=True)),
        "external_favicon": int(any(external(i["href"]) for i in icons)),
        "submit_email": int(any(a.lower().startswith(("mailto:","mail(")) for a in actions)),
        "nb_extCSS": sum(external(i["href"]) for i in css),
        "login_form": int(ext_form or any(not a or a.startswith("#") or a.lower().startswith("javascript:") for a in actions)),
        "form_count":len(forms), "external_form":int(ext_form), "hyperlinks":len(links),
        "external_links":sum(external(a["href"]) for a in links),
        "iframe_count":len(soup.find_all("iframe")),
        "popup_reference":int(any("window.open" in s.get_text() for s in soup.find_all("script"))),
    }

def registration_age(site, out, deadline):
    try:
        body, _, _ = retrieve("https://rdap.org/domain/"+site,deadline,
                              ("application/rdap+json","application/json"),100_000)
        events=json.loads(body).get("events",[])
        dates=[datetime.fromisoformat(e["eventDate"].replace("Z","+00:00")) for e in events
               if e.get("eventAction")=="registration"]
        if dates:
            days=(datetime.now(timezone.utc)-min(dates)).days
            if days>=0:
                out["domain_age"]=days
    except Exception:
        return

def collect(url):
    url=public_url(url)
    deadline=time.monotonic()+2.1
    age={"domain_age":None}
    thread=threading.Thread(target=registration_age,args=(domain(urlsplit(url).hostname),age,deadline),daemon=True)
    thread.start()
    body, final, encoding=retrieve(url,deadline,("text/html","application/xhtml+xml"),HTML_LIMIT)
    try:
        html=body.decode(encoding,errors="replace")
    except LookupError:
        html=body.decode("utf-8",errors="replace")
    fields=page_fields(html,final)
    thread.join(max(0,min(.12,deadline-time.monotonic())))
    return {**fields,**age,"dns_resolved":1,"https":int(urlsplit(url).scheme=="https")}

def reply(request):
    try:
        print(json.dumps({"ok":True,"fields":collect(request["url"])}))
    except InputError as exc:
        print(json.dumps({"ok":False,"invalid":True,"reason":str(exc)}))
    except Unavailable as exc:
        print(json.dumps({"ok":False,"reason":str(exc)}))
    except ssl.SSLCertVerificationError:
        print(json.dumps({"ok":False,"reason":"The site’s TLS certificate could not be verified."}))
    except socket.gaierror:
        print(json.dumps({"ok":False,"reason":"The hostname could not be resolved."}))
    except TimeoutError:
        print(json.dumps({"ok":False,"reason":"The site did not respond before the page check timed out."}))
    except Exception:
        print(json.dumps({"ok":False,"reason":"The website could not be reached or verified."}))

if __name__=="__main__":
    if "--worker" in sys.argv:
        domain("example.org")
        print("ready",flush=True)
        for line in sys.stdin:
            reply(json.loads(line))
            sys.stdout.flush()
    else:
        reply(json.load(sys.stdin))
