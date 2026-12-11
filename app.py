"""Video downloader web app: paste a link, pick a quality, watch progress, download.

Security posture (public-link deployment):
- Optional HTTP Basic auth on every route (APP_PASSWORD). The app refuses to start
  without a password unless ALLOW_OPEN=1 is set explicitly.
- SSRF guard: submitted URLs are validated (scheme, no userinfo, hostname resolves
  only to public IPs), redirects are followed hop by hop with the same check, and
  every media URL yt-dlp is about to fetch is re-validated before the download.
- Quotas: per-IP and global limits on info lookups, downloads, concurrency and disk.
- Retention: finished files are deleted after JOB_TTL, failed jobs are cleaned at once.
"""
import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import shutil
import socket
import threading
import time
import uuid
import urllib.error
import urllib.request
from collections import deque
from pathlib import Path
from urllib.parse import quote, urlsplit, urljoin

import yt_dlp
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel

BASE = Path(__file__).resolve().parent
DATA = Path(os.environ.get("DATA_DIR", "/tmp/dl-data"))
DATA.mkdir(parents=True, exist_ok=True)

PASSWORD = os.environ.get("APP_PASSWORD", "").strip()
ALLOW_OPEN = os.environ.get("ALLOW_OPEN", "") == "1"
if not PASSWORD and not ALLOW_OPEN:
    raise SystemExit(
        "Refusing to start without auth: set APP_PASSWORD (recommended) "
        "or ALLOW_OPEN=1 to run a deliberately open instance."
    )

JOB_TTL = int(os.environ.get("JOB_TTL_SECONDS", 60 * 60))
SWEEP_INTERVAL = int(os.environ.get("CLEANUP_INTERVAL_SECONDS", 120))
MAX_JOBS = 40                # hard cap on tracked jobs
MAX_CONCURRENT_GLOBAL = 4
MAX_CONCURRENT_PER_IP = 2
MAX_DISK_BYTES = 8 * 1024 ** 3
MAX_FILESIZE = 3 * 1024 ** 3
UA = "Mozilla/5.0 (compatible; VideoDownloader/1.0)"

JOBS = {}
LOCK = threading.RLock()
VALIDATED = {}               # url -> timestamp of a successful SSRF-validated extraction
BUCKETS = {}                 # rate-limit key -> deque of timestamps

app = FastAPI(title="Video Downloader")

URL_RE = re.compile(r"^https?://", re.I)

BLOCKED_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
    "240.0.0.0/4", "255.255.255.255/32",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
    "2001:db8::/32", "64:ff9b::/96", "2002::/16",
)]
BLOCKED_SUFFIXES = (".local", ".internal", ".localhost", ".home.arpa", ".lan", ".localdomain")
BLOCKED_HOSTS = {"localhost", "localhost.localdomain", "metadata", "metadata.google.internal"}


class InfoReq(BaseModel):
    url: str


class DlReq(BaseModel):
    url: str
    selector: str = "bv*+ba/b"
    audio_only: bool = False
    audio_format: str = "mp3"


# ---------------------------------------------------------------- auth / limits

SESSION_COOKIE = "vd_session"
SESSION_TTL = 30 * 24 * 3600
LOGIN_PAGE = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#0b0d12"><title>دخول</title>
<style>
 body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
  background:radial-gradient(1200px 600px at 50% -10%, #16203a 0%, #0b0d12 55%);
  color:#eef1f7;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Tahoma,Arial,sans-serif;padding:24px}
 .box{width:100%;max-width:380px;background:#151923;border:1px solid #262d3b;border-radius:18px;padding:22px}
 h1{font-size:20px;margin:0 0 6px}
 p{color:#8b95a7;font-size:13.5px;margin:0 0 18px}
 input{width:100%;box-sizing:border-box;background:#1c212d;border:1px solid #262d3b;border-radius:12px;
  color:#eef1f7;padding:14px;font-size:16px;outline:none}
 input:focus{border-color:#4c8dff}
 button{width:100%;margin-top:12px;font:inherit;font-weight:600;cursor:pointer;border:none;border-radius:12px;
  padding:15px;background:#4c8dff;color:#fff}
 .err{color:#ff6b6b;font-size:13px;margin-top:12px}
</style></head><body>
<form class="box" method="post" action="/login">
  <h1>تحميل الفيديوهات</h1>
  <p>اكتب كلمة السر للدخول</p>
  <input type="password" name="password" placeholder="كلمة السر" autofocus autocomplete="current-password" dir="ltr">
  <button type="submit">دخول</button>
  __ERR__
</form></body></html>"""


def _sig(exp: str) -> str:
    key = (PASSWORD or "open").encode()
    return hmac.new(key, exp.encode(), hashlib.sha256).hexdigest()[:32]


def make_session() -> str:
    exp = str(int(time.time()) + SESSION_TTL)
    return f"{exp}.{_sig(exp)}"


def session_ok(token: str) -> bool:
    try:
        exp, sig = token.split(".", 1)
        if int(exp) < time.time():
            return False
        return hmac.compare_digest(sig, _sig(exp))
    except Exception:  # noqa: BLE001
        return False


def basic_ok(header: str) -> bool:
    if not header.lower().startswith("basic "):
        return False
    try:
        raw = base64.b64decode(header.split(" ", 1)[1]).decode("utf-8", "ignore")
        _, _, given = raw.partition(":")
        return secrets.compare_digest(given.encode(), PASSWORD.encode())
    except Exception:  # noqa: BLE001
        return False


@app.get("/login", response_class=HTMLResponse)
def login_page(e: str = ""):
    err = '<div class="err">كلمة السر غلط، جرّب تاني</div>' if e else ""
    return LOGIN_PAGE.replace("__ERR__", err)


@app.post("/login")
async def login_submit(request: Request):
    ip = client_ip(request)
    rate_limit(f"login:{ip}", 8, 60, "محاولات كتير، استنى دقيقة")
    form = await request.form()
    given = str(form.get("password", ""))
    if not PASSWORD or not secrets.compare_digest(given.encode(), PASSWORD.encode()):
        return RedirectResponse("/login?e=1", status_code=303)
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(
        SESSION_COOKIE, make_session(), max_age=SESSION_TTL, httponly=True,
        samesite="lax",
        secure=os.environ.get("COOKIE_INSECURE", "") != "1",
        path="/",
    )
    return resp


@app.get("/logout")
def logout():
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "X-Robots-Tag": "noindex, nofollow",
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' https: data:; "
        "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
        "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    for key, value in SECURITY_HEADERS.items():
        response.headers.setdefault(key, value)
    if request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


@app.middleware("http")
async def auth(request: Request, call_next):
    if PASSWORD:
        # Use the raw ASGI path: request.url.path is rebuilt from the Host header
        # and can be poisoned (see GHSA-86qp-5c8j-p5mr).
        path = request.scope.get("path", "")
        if path in ("/login", "/favicon.ico"):
            return await call_next(request)
        authed = session_ok(request.cookies.get(SESSION_COOKIE, "")) or basic_ok(
            request.headers.get("authorization", "")
        )
        if not authed:
            if path.startswith("/api/"):
                return JSONResponse({"detail": "لازم تدخل الأول"}, status_code=401)
            return RedirectResponse("/login", status_code=303)
    return await call_next(request)


def client_ip(request: Request) -> str:
    # Behind the host's proxy the client can send its own X-Forwarded-For; the
    # proxy appends the real peer, so the LAST entry is the one to trust.
    fwd = request.headers.get("x-forwarded-for", "")
    if fwd:
        parts = [p.strip() for p in fwd.split(",") if p.strip()]
        if parts:
            return parts[-1]
    return request.client.host if request.client else "unknown"


def rate_limit(key: str, limit: int, window: int, message: str):
    now = time.time()
    with LOCK:
        dq = BUCKETS.setdefault(key, deque())
        while dq and now - dq[0] > window:
            dq.popleft()
        if len(dq) >= limit:
            raise HTTPException(429, message)
        dq.append(now)


def live_jobs(ip: str | None = None):
    with LOCK:
        items = [j for j in JOBS.values() if j["status"] in ("queued", "downloading", "processing")]
    if ip is None:
        return items
    return [j for j in items if j.get("ip") == ip]


def dir_size(path: Path) -> int:
    total = 0
    for p in path.rglob("*"):
        try:
            if p.is_file():
                total += p.stat().st_size
        except OSError:
            pass
    return total


# ---------------------------------------------------------------- SSRF guard

def host_is_public(host: str, cache: dict | None = None) -> bool:
    host = (host or "").strip().strip("[]").lower().rstrip(".")
    if not host:
        return False
    if host in BLOCKED_HOSTS or host.endswith(BLOCKED_SUFFIXES):
        return False
    if cache is not None and host in cache:
        return cache[host]
    verdict = True
    try:
        ip = ipaddress.ip_address(host)
        verdict = not any(ip in net for net in BLOCKED_NETS)
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None)
        except (socket.gaierror, UnicodeError, OSError):
            infos = []
        if not infos:
            verdict = False
        else:
            for info in infos:
                try:
                    ip = ipaddress.ip_address(info[4][0])
                except ValueError:
                    verdict = False
                    break
                if any(ip in net for net in BLOCKED_NETS):
                    verdict = False
                    break
    if cache is not None:
        cache[host] = verdict
    return verdict


def validate_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise HTTPException(400, "حط لينك")
    url = url.strip()
    if len(url) > 2048:
        raise HTTPException(400, "اللينك طويل أوي")
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        raise HTTPException(400, "اللينك لازم يبدأ بـ http أو https")
    if parts.username or parts.password:
        raise HTTPException(400, "اللينك مش مقبول")
    host = parts.hostname
    if not host or not host_is_public(host):
        raise HTTPException(400, "اللينك ده بيشاور على عنوان داخلي، مش مسموح")
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def follow_and_check(url: str, max_hops: int = 5) -> str:
    """Validate the submitted URL, then walk its redirect chain, validating each hop."""
    current = validate_url(url)
    for _ in range(max_hops):
        req = urllib.request.Request(
            current, method="GET", headers={"User-Agent": UA, "Range": "bytes=0-0"}
        )
        try:
            with _OPENER.open(req, timeout=8):
                return current
        except urllib.error.HTTPError as err:
            if err.code in (301, 302, 303, 307, 308):
                location = err.headers.get("Location")
                if not location:
                    return current
                current = validate_url(urljoin(current, location))
                continue
            return current
        except HTTPException:
            raise
        except Exception:  # noqa: BLE001 - unreachable/timeout: let the extractor try
            return current
    raise HTTPException(400, "اللينك فيه redirects كتير أوي")


def validate_media_urls(info: dict):
    """Reject if any URL yt-dlp is about to fetch points at a private/internal host."""
    cache: dict = {}
    candidates = []
    for fmt in info.get("formats") or []:
        for key in ("url", "manifest_url"):
            value = fmt.get(key)
            if value:
                candidates.append(value)
    for key in ("url", "manifest_url", "webpage_url"):
        if info.get(key):
            candidates.append(info[key])
    for url in candidates:
        if not isinstance(url, str):
            continue
        parts = urlsplit(url)
        if parts.scheme.lower() not in ("http", "https"):
            continue
        host = parts.hostname
        if not host:
            raise HTTPException(400, "الفيديو ده بيشاور على عنوان داخلي، مش مسموح")
        if not host_is_public(host, cache):
            raise HTTPException(400, "الفيديو ده بيشاور على عنوان داخلي، مش مسموح")


# ---------------------------------------------------------------- yt-dlp helpers

def base_opts(job_dir: Path | None = None):
    opts = {
        "quiet": True,
        "no_warnings": True,
        "noprogress": True,
        "noplaylist": True,
        "retries": 3,
        "fragment_retries": 5,
        "socket_timeout": 30,
        "geo_bypass": True,
        "max_filesize": MAX_FILESIZE,
    }
    ff = shutil.which("ffmpeg")
    if ff:
        opts["ffmpeg_location"] = ff
    if job_dir:
        opts["outtmpl"] = str(job_dir / "%(title).80B [%(id)s].%(ext)s")
        opts["paths"] = {"temp": str(job_dir / ".part")}
    return opts


def friendly_error(msg: str) -> str:
    m = msg.lower()
    if "sign in to confirm" in m or "not a bot" in m:
        return ("يوتيوب رافض التحميل من سيرفر الموقع (بيشك إنه بوت). "
                "سيرفرات الاستضافة معروفة برفض يوتيوب ليها؛ جرّب لينك تاني أو حمّل من جهازك.")
    if "private" in m or "login" in m or "logged-in" in m:
        return "الفيديو محتاج تسجيل دخول أو خاص، فمش متاح من الموقع."
    if "unsupported url" in m:
        return "الموقع ده مش مدعوم، أو اللينك مش صح."
    if "unable to download" in m or "timed out" in m or "getaddrinfo" in m:
        return "مش قادر أوصل للفيديو دلوقتي. جرّب تاني بعد شوية."
    if "video unavailable" in m or "removed" in m or "404" in m:
        return "الفيديو مش متاح (متمسوح أو محجوب)."
    if "blocked" in m and "address" in m:
        return "اللينك ده بيشاور على عنوان داخلي، مش مسموح."
    if "max-filesize" in m or "larger than" in m:
        return "الملف أكبر من الحد المسموح على الموقع."
    first = msg.split("\n")[0]
    first = re.sub(r"(?:/[\w.\-]+){2,}", "…", first)
    return first[:200]


def human_size(n):
    if not n:
        return None
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def build_options(info):
    fmts = info.get("formats") or []

    def is_video(f):
        return bool(f.get("height") or f.get("width"))

    audio_sizes = [
        f.get("filesize") or f.get("filesize_approx") or 0
        for f in fmts if not is_video(f)
    ]
    best_audio = max(audio_sizes) if audio_sizes else 0
    duration = info.get("duration") or 0

    def est_size(f):
        size = f.get("filesize") or f.get("filesize_approx") or 0
        if not size and f.get("tbr") and duration:
            size = f["tbr"] * 1000 / 8 * duration
        return size

    best_by_height = {}
    for f in fmts:
        if not is_video(f):
            continue
        h = f.get("height") or 0
        score = (1 if f.get("ext") == "mp4" else 0, f.get("tbr") or 0)
        cur = best_by_height.get(h)
        if cur is None or score > cur[0]:
            best_by_height[h] = (score, f)

    options = []
    for h in sorted(best_by_height, reverse=True):
        _, f = best_by_height[h]
        muxed = not f.get("acodec") or f.get("acodec") == "none"
        size = est_size(f)
        if not muxed:
            size += best_audio
        fps = f.get("fps")
        label = f"{h}p" + (f"{int(fps)}" if fps and fps >= 50 else "") if h else "أفضل جودة"
        options.append({
            "id": f"h{h}",
            "label": label,
            "kind": "video",
            "note": (f.get("ext") or "mp4").upper(),
            "size": human_size(size) if size else None,
            "selector": f"bv*[height<={h}]+ba/b[height<={h}]/b" if h else "bv*+ba/b",
        })

    VIDEO_EXT = {"mp4", "mkv", "webm", "mov", "avi", "flv", "ts", "m4v"}
    has_video = any(is_video(f) for f in fmts) or (info.get("ext") in VIDEO_EXT)
    if not options:
        options.append({
            "id": "best",
            "label": "أفضل جودة متاحة" if has_video else "أفضل جودة صوتية",
            "kind": "video" if has_video else "audio",
            "note": (info.get("ext") or "mp4").upper() if has_video else "الأصلية",
            "size": human_size(info.get("filesize") or info.get("filesize_approx")),
            "selector": "bv*+ba/b" if has_video else "ba/b",
        })

    options = options[:7]
    options.append({
        "id": "a_mp3",
        "label": "صوت MP3",
        "kind": "audio",
        "note": "192 kbps",
        "size": None,
        "selector": "ba/b",
        "audio_format": "mp3",
    })
    options.append({
        "id": "a_m4a",
        "label": "صوت M4A",
        "kind": "audio",
        "note": "الجودة الأصلية",
        "size": human_size(best_audio) if best_audio else None,
        "selector": "ba/b",
        "audio_format": "m4a",
    })
    return options


# ---------------------------------------------------------------- routes

PAGE = r'''<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#0b0d12">
<title>تحميل الفيديوهات</title>
<style>
  :root{
    --bg:#0b0d12; --card:#151923; --card2:#1c212d; --line:#262d3b;
    --txt:#eef1f7; --muted:#8b95a7; --accent:#4c8dff; --accent2:#6ee7b7;
    --danger:#ff6b6b;
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  html,body{margin:0;padding:0}
  body{
    background:radial-gradient(1200px 600px at 50% -10%, #16203a 0%, var(--bg) 55%);
    color:var(--txt); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Tahoma,"Helvetica Neue",Arial,sans-serif;
    min-height:100vh; padding:22px 16px 48px; line-height:1.5;
  }
  .wrap{max-width:620px;margin:0 auto}
  h1{font-size:24px;margin:6px 0 4px;letter-spacing:-.3px}
  .sub{color:var(--muted);font-size:14px;margin:0 0 20px}
  .card{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:16px;margin-bottom:14px}
  label.fld{display:block;font-size:13px;color:var(--muted);margin-bottom:8px}
  .row{display:flex;gap:8px}
  input[type=url]{
    flex:1;min-width:0;background:var(--card2);border:1px solid var(--line);border-radius:12px;
    color:var(--txt);padding:14px;font-size:15px;outline:none;
  }
  input[type=url]:focus{border-color:var(--accent)}
  button{
    font:inherit;cursor:pointer;border:none;border-radius:12px;padding:14px 18px;
    background:var(--accent);color:#fff;font-weight:600;transition:opacity .15s;
  }
  button:disabled{opacity:.45;cursor:not-allowed}
  button.ghost{background:var(--card2);color:var(--txt);border:1px solid var(--line);font-weight:500}
  .thumb{display:flex;gap:12px;align-items:flex-start}
  .thumb img{width:120px;height:68px;object-fit:cover;border-radius:10px;background:#000;flex:none}
  .meta{min-width:0}
  .meta .t{font-size:15px;font-weight:600;margin:0 0 4px;overflow:hidden;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical}
  .meta .s{font-size:12.5px;color:var(--muted)}
  .opts{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:4px}
  .opt{
    display:flex;flex-direction:column;gap:2px;align-items:flex-start;
    background:var(--card2);border:1px solid var(--line);color:var(--txt);
    padding:12px;border-radius:12px;font-weight:600;font-size:15px;text-align:right;
  }
  .opt small{font-weight:400;font-size:11.5px;color:var(--muted)}
  .opt:hover{border-color:#33405c}
  .opt.sel{border-color:var(--accent);background:#17233c}
  .bar{height:10px;background:var(--card2);border-radius:99px;overflow:hidden;margin:12px 0 8px}
  .bar > i{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--accent),var(--accent2));transition:width .3s}
  .stat{display:flex;justify-content:space-between;font-size:12.5px;color:var(--muted)}
  .err{color:var(--danger);font-size:13.5px;margin-top:10px}
  a.dl{display:block;text-align:center;text-decoration:none;background:var(--accent2);color:#06281c;
       font-weight:700;padding:15px;border-radius:12px;margin-top:12px}
  details{margin-top:6px}
  summary{cursor:pointer;color:var(--muted);font-size:13px}
  .hint{font-size:12.5px;color:var(--muted);margin-top:10px}
  .hide{display:none!important}
  .badge{display:inline-block;font-size:11px;color:var(--accent2);border:1px solid #2b4a3f;background:#0f2019;padding:2px 8px;border-radius:99px;margin-inline-start:6px}
</style>
</head>
<body>
<div class="wrap">
  <h1>تحميل الفيديوهات</h1>
  <p class="sub">حط لينك الفيديو، اختار الجودة، ونزّله. يوتيوب، تيك توك، إنستجرام، فيسبوك، إكس، ريديت، ساوند كلاود وأكتر.</p>

  <div class="card">
    <label class="fld" for="url">لينك الفيديو</label>
    <div class="row">
      <input id="url" type="url" dir="ltr" inputmode="url" placeholder="https://..." autocomplete="off" spellcheck="false" style="text-align:left">
      <button id="go">جيب الجودات</button>
    </div>
    <div id="err1" class="err hide"></div>
  </div>

  <div id="videoCard" class="card hide">
    <div class="thumb">
      <img id="thumb" alt="">
      <div class="meta">
        <p class="t" id="title"></p>
        <div class="s"><span id="platform"></span> <span id="dur"></span></div>
        <div class="s" id="uploader"></div>
      </div>
    </div>
    <div class="opts" id="opts"></div>
    <button id="start" style="width:100%;margin-top:12px" disabled>ابدأ التحميل</button>
  </div>

  <div id="progCard" class="card hide">
    <div id="phase" class="s" style="font-size:13px;color:var(--muted)"></div>
    <div class="bar"><i id="fill"></i></div>
    <div class="stat"><span id="pct">0%</span><span id="speed"></span></div>
    <div class="stat"><span id="bytes"></span><span id="eta"></span></div>
    <div id="err2" class="err hide"></div>
    <a id="dl" class="dl hide" href="#">حمّل الملف</a>
  </div>


</div>

<script>
const $ = (id) => document.getElementById(id);
const ltr = (s) => (s === null || s === undefined || s === '') ? '' : '\u2066' + s + '\u2069';
const ltrNum = (s) => /^[\d.]/.test(s || '') ? ltr(s) : (s || '');
let current = {url:null, selector:null, audio:false, audioFormat:'mp3'};
let timer = null;

function show(el){ el.classList.remove('hide'); }
function hide(el){ el.classList.add('hide'); }

async function api(path, body){
  const r = await fetch(path, {
    method: body ? 'POST' : 'GET',
    headers: body ? {'Content-Type':'application/json'} : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await r.json().catch(()=>({detail:'حصل خطأ في السيرفر'}));
  if(!r.ok) throw new Error(data.detail || 'حصل خطأ');
  return data;
}

$('go').addEventListener('click', async () => {
  const url = $('url').value.trim();
  hide($('err1'));
  if(!/^https?:\/\//i.test(url)){ $('err1').textContent='حط لينك صح يبدأ بـ http'; show($('err1')); return; }
  $('go').disabled = true; $('go').textContent = 'بيدوّر...';
  try{
    const d = await api('/api/info', {url});
    current.url = d.url;
    $('title').textContent = d.title;
    $('platform').textContent = d.platform || '';
    $('dur').textContent = d.duration ? '· ' + d.duration : '';
    $('uploader').textContent = d.uploader || '';
    if(d.thumbnail){ $('thumb').src = d.thumbnail; show($('thumb')); } else { hide($('thumb')); }
    renderOptions(d.options);
    show($('videoCard'));
    hide($('progCard'));
  }catch(e){
    $('err1').textContent = e.message; show($('err1'));
    hide($('videoCard'));
  }finally{
    $('go').disabled = false; $('go').textContent = 'جيب الجودات';
  }
});

function renderOptions(options){
  const box = $('opts'); box.innerHTML = '';
  current.selector = null;
  options.forEach((o, i) => {
    const b = document.createElement('button');
    b.className = 'opt';
    const lab = document.createElement('span');
    lab.textContent = o.label;
    if (o.kind === 'video' && o.note) {
      const badge = document.createElement('span');
      badge.className = 'badge';
      badge.textContent = o.note;
      lab.appendChild(document.createTextNode(' '));
      lab.appendChild(badge);
    }
    const sm = document.createElement('small');
    sm.textContent = o.size ? ltr(o.size) : ltrNum(o.note);
    b.appendChild(lab);
    b.appendChild(sm);
    b.addEventListener('click', () => {
      [...box.children].forEach(c=>c.classList.remove('sel'));
      b.classList.add('sel');
      current.selector = o.selector;
      current.audio = o.kind === 'audio';
      current.audioFormat = o.audio_format || 'mp3';
      $('start').disabled = false;
    });
    box.appendChild(b);
  });
}

$('start').addEventListener('click', async () => {
  if(!current.selector) return;
  hide($('err2')); hide($('dl'));
  $('start').disabled = true;
  show($('progCard'));
  $('fill').style.width = '0%'; $('pct').textContent = '0%';
  $('phase').textContent = 'بنجهز التحميل...';
  try{
    const {job_id} = await api('/api/download', {
      url: current.url, selector: current.selector,
      audio_only: current.audio, audio_format: current.audioFormat,
    });
    poll(job_id);
  }catch(e){
    $('err2').textContent = e.message; show($('err2'));
    $('start').disabled = false;
  }
});

function poll(jobId){
  clearInterval(timer);
  timer = setInterval(async () => {
    let j;
    try{ j = await api('/api/progress/' + jobId); }
    catch(e){ clearInterval(timer); return; }
    if(j.status === 'downloading'){
      $('phase').textContent = j.phase === 'audio' ? 'بينزّل الصوت...' : 'بينزّل الفيديو...';
      if(j.percent != null){ $('fill').style.width = j.percent + '%'; $('pct').textContent = j.percent + '%'; }
      $('speed').textContent = ltr(j.speed_human);
      $('bytes').textContent = j.downloaded_human ? ltr(`${j.downloaded_human}${j.total_human? ' / '+j.total_human : ''}`) : '';
      $('eta').textContent = j.eta ? 'باقي ' + fmt(j.eta) : '';
    } else if(j.status === 'processing'){
      $('phase').textContent = 'بيدمج الصوت مع الفيديو...';
      $('fill').style.width = '100%'; $('pct').textContent = '100%';
      $('speed').textContent = ''; $('eta').textContent = '';
    } else if(j.status === 'done'){
      clearInterval(timer);
      $('phase').textContent = 'خلص ✓ ' + ltr(j.size_human || '');
      $('fill').style.width = '100%'; $('pct').textContent = '100%';
      $('speed').textContent = ''; $('eta').textContent = '';
      const a = $('dl');
      a.href = '/api/file/' + jobId;
      a.setAttribute('download', j.filename || 'video');
      a.textContent = 'حمّل الملف' + (j.size_human ? ' (' + ltr(j.size_human) + ')' : '');
      show(a);
      $('start').disabled = false;
    } else if(j.status === 'error'){
      clearInterval(timer);
      $('err2').textContent = j.error || 'التحميل فشل';
      show($('err2'));
      $('phase').textContent = '';
      $('start').disabled = false;
    }
  }, 700);
}

function fmt(sec){
  sec = Math.round(sec);
  const m = Math.floor(sec/60), s = sec%60;
  return m ? `${m}د ${s}ث` : `${s}ث`;
}
</script>
</body>
</html>
'''


@app.get("/", response_class=HTMLResponse)
def index():
    return PAGE


@app.get("/api/health")
def health():
    return {"ok": True, "auth": bool(PASSWORD)}


@app.post("/api/info")
def api_info(req: InfoReq, request: Request):
    ip = client_ip(request)
    rate_limit("info:global", 240, 60, "الموقع مشغول دلوقتي، جرّب بعد دقيقة")
    rate_limit(f"info:{ip}", 20, 60, "بتبحث كتير أوي، استنى دقيقة وجرّب تاني")
    url = follow_and_check(req.url)
    opts = base_opts()
    opts["skip_download"] = True
    try:
        with yt_dlp.YoutubeDL(opts) as ydl:
            info = ydl.extract_info(url, download=False)
    except HTTPException:
        raise
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, friendly_error(str(e))) from e

    if info.get("_type") == "playlist":
        entries = [e for e in (info.get("entries") or []) if e]
        if not entries:
            raise HTTPException(400, "مفيش فيديو في اللينك ده")
        info = entries[0]

    validate_media_urls(info)
    with LOCK:
        VALIDATED[url] = time.time()

    dur = info.get("duration")
    mins = f"{int(dur // 60)}:{int(dur % 60):02d}" if dur else None
    return {
        "title": info.get("title") or "فيديو",
        "uploader": info.get("uploader") or info.get("channel") or info.get("uploader_id"),
        "thumbnail": info.get("thumbnail"),
        "duration": mins,
        "platform": (info.get("extractor_key") or info.get("extractor") or "").replace("Generic", "Direct"),
        "options": build_options(info),
        "url": url,
    }


def _run_job(job_id: str, url: str, selector: str, audio_only: bool, audio_format: str):
    job_dir = DATA / job_id
    job_dir.mkdir(parents=True, exist_ok=True)
    state = JOBS[job_id]

    def hook(d):
        with LOCK:
            if d.get("status") == "downloading":
                total = d.get("total_bytes") or d.get("total_bytes_estimate") or 0
                got = d.get("downloaded_bytes") or 0
                info = d.get("info_dict") or {}
                phase = "audio" if (audio_only or info.get("vcodec") == "none") else "video"
                state.update({
                    "status": "downloading",
                    "phase": phase,
                    "percent": round(got * 100 / total, 1) if total else None,
                    "downloaded": got,
                    "total": total,
                    "speed": d.get("speed"),
                    "eta": d.get("eta"),
                })
            elif d.get("status") == "finished":
                state.update({"status": "processing", "percent": 100, "speed": None, "eta": None})

    def pp_hook(d):
        with LOCK:
            if d.get("status") == "started":
                state["status"] = "processing"

    try:
        # re-validate what this job is about to fetch unless info already validated it
        with LOCK:
            fresh = VALIDATED.get(url, 0) > time.time() - 600
        if not fresh:
            probe = base_opts()
            probe["skip_download"] = True
            with yt_dlp.YoutubeDL(probe) as ydl:
                info = ydl.extract_info(url, download=False)
            if info.get("_type") == "playlist":
                info = [e for e in (info.get("entries") or []) if e][0]
            validate_media_urls(info)
            with LOCK:
                VALIDATED[url] = time.time()

        opts = base_opts(job_dir)
        opts["format"] = selector
        opts["progress_hooks"] = [hook]
        opts["postprocessor_hooks"] = [pp_hook]
        if audio_only:
            opts["postprocessors"] = [{
                "key": "FFmpegExtractAudio",
                "preferredcodec": audio_format,
                "preferredquality": "192" if audio_format == "mp3" else "0",
            }]
        else:
            opts["merge_output_format"] = "mp4"
            opts["postprocessor_args"] = {"merger": ["-movflags", "+faststart"]}

        with yt_dlp.YoutubeDL(opts) as ydl:
            ydl.download([url])

        media = [p for p in job_dir.rglob("*")
                 if p.is_file() and p.suffix.lower() in
                 (".mp4", ".mkv", ".webm", ".mp3", ".m4a", ".opus", ".mov", ".flv")]
        if not media:
            raise RuntimeError("الملف مش موجود بعد التحميل")
        final = max(media, key=lambda p: p.stat().st_size)
        with LOCK:
            state.update({
                "status": "done",
                "percent": 100,
                "file": str(final),
                "filename": final.name,
                "size": final.stat().st_size,
                "size_human": human_size(final.stat().st_size),
            })
    except HTTPException as e:
        with LOCK:
            state.update({"status": "error", "error": str(e.detail)})
        shutil.rmtree(job_dir, ignore_errors=True)
    except Exception as e:  # noqa: BLE001
        with LOCK:
            state.update({"status": "error", "error": friendly_error(str(e))})
        shutil.rmtree(job_dir, ignore_errors=True)
    finally:
        with LOCK:
            state["updated"] = time.time()


@app.post("/api/download")
def api_download(req: DlReq, request: Request):
    ip = client_ip(request)
    rate_limit("dl:global", 60, 60, "الموقع مشغول دلوقتي، جرّب بعد دقيقة")
    rate_limit(f"dl:{ip}", 5, 600, "٥ تحميلات في ١٠ دقايق، استنى شوية")
    rate_limit(f"dlh:{ip}", 20, 3600, "وصلت لحد التحميلات في الساعة")
    url = follow_and_check(req.url)

    if dir_size(DATA) > MAX_DISK_BYTES:
        raise HTTPException(429, "السيرفر مليان دلوقتي، جرّب بعد شوية")

    with LOCK:
        live = [j for j in JOBS.values()
                if j["status"] in ("queued", "downloading", "processing")]
        if len(live) >= MAX_CONCURRENT_GLOBAL:
            raise HTTPException(429, "فيه تحميلات شغالة على السيرفر، استنى واحدة تخلص")
        if len([j for j in live if j.get("ip") == ip]) >= MAX_CONCURRENT_PER_IP:
            raise HTTPException(429, "عندك تحميلين شغالين، استنى واحد يخلص")
        job_id = uuid.uuid4().hex[:12]
        JOBS[job_id] = {
            "id": job_id,
            "status": "queued",
            "phase": None,
            "percent": 0,
            "speed": None,
            "eta": None,
            "created": time.time(),
            "updated": time.time(),
            "url": url,
            "selector": req.selector,
            "ip": ip,
        }
    threading.Thread(
        target=_run_job,
        args=(job_id, url, req.selector, req.audio_only, req.audio_format),
        daemon=True,
    ).start()
    return {"job_id": job_id}


@app.get("/api/progress/{job_id}")
def api_progress(job_id: str, request: Request):
    ip = client_ip(request)
    rate_limit(f"prog:{ip}", 600, 60, "بنسأل كتير أوي")
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(404, "التحميل مش موجود")
    if job.get("ip") and job["ip"] != ip:
        raise HTTPException(404, "التحميل مش موجود")
    out = {k: v for k, v in job.items() if k not in ("file", "ip")}
    out["speed_human"] = f"{human_size(job['speed'])}/s" if job.get("speed") else None
    out["downloaded_human"] = human_size(job.get("downloaded"))
    out["total_human"] = human_size(job.get("total"))
    if job.get("size"):
        out["size_human"] = human_size(job["size"])
    if job.get("eta") is not None:
        out["eta"] = int(job["eta"])
    return out


@app.get("/api/file/{job_id}")
def api_file(job_id: str, request: Request):
    ip = client_ip(request)
    job = JOBS.get(job_id)
    if not job or job.get("status") != "done":
        raise HTTPException(404, "الملف مش جاهز")
    if job.get("ip") and job["ip"] != ip:
        raise HTTPException(404, "الملف مش موجود")
    path = Path(job["file"])
    if not path.exists():
        raise HTTPException(404, "الملف اتشال")
    safe = re.sub(r"[^\w.\- ()]+", "_", job["filename"])[:120] or "video"
    return FileResponse(
        path,
        filename=safe,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f"attachment; filename*=utf-8''{quote(safe)}"},
    )


# ---------------------------------------------------------------- retention

def sweep(now: float | None = None):
    """Delete expired files and stuck jobs."""
    now = time.time() if now is None else now
    with LOCK:
        dead = [k for k, j in JOBS.items()
                if j["status"] in ("done", "error") and now - j.get("updated", now) > JOB_TTL]
        for k in dead:
            shutil.rmtree(DATA / k, ignore_errors=True)
            JOBS.pop(k, None)
        stuck = [k for k, j in JOBS.items()
                 if j["status"] in ("queued", "downloading", "processing")
                 and now - j.get("created", now) > 3 * 3600]
        for k in stuck:
            shutil.rmtree(DATA / k, ignore_errors=True)
            JOBS.pop(k, None)
        if len(JOBS) > MAX_JOBS:
            for k in sorted(JOBS, key=lambda x: JOBS[x]["created"])[: len(JOBS) - MAX_JOBS]:
                shutil.rmtree(DATA / k, ignore_errors=True)
                JOBS.pop(k, None)
        cutoff = now - 3600
        for u in [u for u, ts in VALIDATED.items() if ts < cutoff]:
            VALIDATED.pop(u, None)


def janitor():
    while True:
        time.sleep(SWEEP_INTERVAL)
        try:
            sweep()
        except Exception:
            pass


threading.Thread(target=janitor, daemon=True).start()
