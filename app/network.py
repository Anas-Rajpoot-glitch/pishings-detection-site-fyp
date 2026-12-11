"""Public-only HTTP fetching for the isolated evidence process."""
import gzip
import http.client
import io
import ipaddress
import re
import socket
import ssl
import time
import zlib
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import certifi

class InputError(ValueError):
    pass

class Unavailable(Exception):
    pass

def public_ip(address):
    ip = ipaddress.ip_address(address)
    return (ip.is_global and not ip.is_multicast and not ip.is_reserved
            and not (ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo)))

def public_url(raw):
    text = raw.strip()
    if not text or len(text) > 2048 or "\\" in text or any(ord(c) < 33 or ord(c) == 127 for c in text):
        raise InputError("Enter a single public HTTP or HTTPS address.")
    try:
        p = urlsplit(text)
        if p.scheme not in {"http", "https"} or not p.hostname or p.username is not None or p.password is not None:
            raise InputError("Use a public HTTP or HTTPS address without embedded credentials.")
        host = p.hostname.rstrip(".").encode("idna").decode("ascii").lower()
        if p.port is not None and p.port != (443 if p.scheme == "https" else 80):
            raise InputError("Only standard HTTP and HTTPS ports are supported.")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            if (len(host)>253 or "." not in host or host.rsplit(".",1)[-1].isdigit()
                    or host.endswith((".localhost",".local",".internal",".lan",".test",".invalid",".onion",".home.arpa"))
                    or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split("."))):
                raise InputError("Enter a publicly routable website address.")
        else:
            if not public_ip(str(ip)):
                raise InputError("Private and reserved network addresses cannot be scanned.")
        authority = f"[{host}]" if ":" in host else host
        return urlunsplit((p.scheme, authority, p.path or "/", p.query, ""))
    except InputError:
        raise
    except (ValueError, UnicodeError) as exc:
        raise InputError("The website address is malformed.") from exc

def remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise Unavailable("The website exceeded the scan deadline.")
    return left

def retrieve(url, deadline, accepted, limit):
    """Resolve and pin every hop. No cookies, proxies, scripts or subresource requests."""
    for _ in range(3):
        url = public_url(url)
        p = urlsplit(url)
        port = 443 if p.scheme == "https" else 80
        records = socket.getaddrinfo(p.hostname, port, type=socket.SOCK_STREAM)
        if not records:
            raise Unavailable("The hostname did not resolve.")
        if any(not public_ip(r[4][0]) for r in records):
            raise InputError("This address or redirect resolves outside the public network.")
        # Prefer IPv4 on dual-stack laptops with no usable IPv6 route.
        records.sort(key=lambda r: r[0] != socket.AF_INET)
        conn = http.client.HTTPConnection(p.hostname, port, timeout=remaining(deadline))
        try:
            family, kind, protocol, _, addr = records[0]
            conn.sock = socket.socket(family, kind, protocol)
            conn.sock.settimeout(remaining(deadline))
            conn.sock.connect(addr)
            if p.scheme == "https":
                ctx = ssl.create_default_context(cafile=certifi.where())
                conn.sock = ctx.wrap_socket(conn.sock, server_hostname=p.hostname)
            path = quote(p.path or "/", safe="/%:@!$&'()*+,;=-._~")
            if p.query:
                path += "?" + quote(p.query,safe="/%?:@!$&'()*+,;=-._~[]")
            conn.request("GET", path, headers={"User-Agent":"LinkSentry/1.0","Accept":", ".join(accepted),
                                              "Accept-Encoding":"gzip, identity","Connection":"close"})
            res = conn.getresponse()
            if res.status in (301,302,303,307,308):
                location = res.getheader("Location")
                if not location:
                    raise Unavailable("The website returned an incomplete redirect.")
                url = urljoin(url, location)
                continue
            if not 200 <= res.status < 300:
                if res.status in (401,403):
                    raise Unavailable(f"The site restricted access to its page (HTTP {res.status}).")
                raise Unavailable(f"The website returned HTTP {res.status}.")
            if res.getheader("Content-Type","").split(";")[0].strip().lower() not in accepted:
                raise Unavailable("The response did not contain supported content.")
            body = read_body(res, limit)
            return body, url, res.headers.get_content_charset() or "utf-8"
        finally:
            conn.close()
    raise Unavailable("The website exceeded the redirect limit.")

def read_body(response, limit):
    encoding = response.getheader("Content-Encoding", "identity").strip().lower()
    if encoding not in ("", "identity", "gzip", "x-gzip"):
        raise Unavailable("The site used an unsupported response encoding.")
    body = response.read(limit + 1)
    if len(body) <= limit and encoding in ("gzip", "x-gzip"):
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
                body = stream.read(limit + 1)
        except (OSError, EOFError, zlib.error) as exc:
            raise Unavailable("The compressed response could not be read.") from exc
    if len(body) > limit:
        raise Unavailable("The page exceeded the scanner’s size limit.")
    if not body:
        raise Unavailable("The site returned an empty response.")
    return body
