"""Cyberwire auto-news: reads security RSS feeds and adds new stories to your Firebase database.
Runs on a schedule via GitHub Actions (see news.yml). Uses only the Python standard library."""
import hashlib, html, json, re, sys, time, urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

FEEDS = [
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("SecurityWeek", "https://www.securityweek.com/feed/"),
]
MAX_NEW = 12        # most stories added per run
MAX_AGE_DAYS = 5    # ignore older stories
KEEP = 80           # keep this many bot stories, delete older ones
EXCERPT = 220       # characters of the feed's own summary to show (0 = headline and link only)

TAG_RULES = [
    ("vulnerability", r"cve-\d{4}-\d+|vulnerabilit|zero-day|0-day|\bpatch|\brce\b|exploit"),
    ("malware", r"malware|ransomware|trojan|botnet|backdoor|stealer|spyware|phishing|\bworm\b"),
    ("breach", r"breach|leak|stolen|exposed|hacked|data theft|compromis"),
    ("policy", r"\blaws?\b|regulat|\bfined?\b|sanction|arrest|court|\bbill\b|\bban\b|gdpr|congress|indict"),
    ("research", r"research|study|analysis|\breport\b|paper"),
]

def http(url, method="GET", data=None):
    req = urllib.request.Request(url, method=method, data=data,
        headers={"User-Agent": "cyberwire-bot/1.0", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=25) as r:
        return r.read()

def clean(s):
    s = html.unescape(re.sub(r"<[^>]+>", " ", s or ""))
    s = re.sub(r"[\x00-\x1f\x7f]", " ", s)
    return re.sub(r"\s+", " ", s).strip()

def parse(xml_bytes):
    root = ET.fromstring(xml_bytes)
    items = []
    for it in root.iter():
        if it.tag.split("}")[-1] not in ("item", "entry"):
            continue
        d = {}
        for ch in it:
            n = ch.tag.split("}")[-1]
            if n == "title":
                d["title"] = ch.text or ""
            elif n == "link":
                href, rel = ch.get("href"), ch.get("rel")
                if href and rel in (None, "alternate"):
                    d.setdefault("link", href)
                elif ch.text and ch.text.strip():
                    d.setdefault("link", ch.text.strip())
            elif n in ("pubDate", "published", "updated", "date"):
                d.setdefault("date", ch.text or "")
            elif n in ("description", "summary"):
                d.setdefault("desc", ch.text or "")
        items.append(d)
    return items

def to_ms(s):
    try:
        dt = parsedate_to_datetime(s)
    except Exception:
        try:
            dt = datetime.fromisoformat((s or "").replace("Z", "+00:00"))
        except Exception:
            return int(time.time() * 1000)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1000)

def guess_tag(text):
    t = text.lower()
    for tag, pat in TAG_RULES:
        if re.search(pat, t):
            return tag
    return "other"

def b36(n):
    chars, out = "0123456789abcdefghijklmnopqrstuvwxyz", ""
    while n:
        n, r = divmod(n, 36)
        out = chars[r] + out
    return out.rjust(9, "0")

def main():
    db = json.load(open("config.json")).get("dbUrl", "").strip().rstrip("/")
    if not db.startswith("https://"):
        print("config.json has no valid dbUrl"); sys.exit(1)
    existing = json.loads(http(db + "/posts.json?shallow=true") or b"null") or {}
    seen = {k.rsplit("-", 1)[-1] for k in existing if k.startswith("bot-")}
    cutoff = int((time.time() - MAX_AGE_DAYS * 86400) * 1000)
    found = []
    for src, url in FEEDS:
        try:
            items = parse(http(url))
        except Exception as e:
            print("skipped", src, "-", e); continue
        for d in items[:15]:
            link = (d.get("link") or "").strip()
            title = clean(d.get("title"))[:140]
            if not link.startswith("https://") or not title:
                continue
            h = hashlib.sha1(link.encode()).hexdigest()[:8]
            ts = to_ms(d.get("date"))
            if h in seen or ts < cutoff:
                continue
            seen.add(h)
            desc = clean(d.get("desc"))
            if EXCERPT and desc:
                desc = (desc[:EXCERPT].rsplit(" ", 1)[0] + "…") if len(desc) > EXCERPT else desc
            else:
                desc = ""
            body = (desc + "\n\n" if desc else "") + "Source: " + src
            key = "bot-" + b36(ts) + "-" + h
            found.append((ts, key, {"id": key, "title": title, "body": body,
                "tag": guess_tag(title + " " + desc), "source": link, "img": "",
                "by": "bot", "owner": "bot", "createdAt": ts, "edited": False}))
    found.sort(reverse=True)
    failed = 0
    added = []
    for ts, key, entry in found[:MAX_NEW]:
        try:
            http(db + "/posts/" + key + ".json", "PUT", json.dumps(entry).encode())
            added.append(key); print("added:", entry["title"])
        except Exception as e:
            failed += 1; print("could not add", key, "-", e)
    bots = sorted([k for k in existing if k.startswith("bot-")] + added, reverse=True)
    for key in bots[KEEP:]:
        try:
            http(db + "/posts/" + key + ".json", "DELETE"); print("removed old:", key)
        except Exception as e:
            print("could not remove", key, "-", e)
    print("done:", len(added), "added,", failed, "failed")
    sys.exit(1 if failed else 0)

if __name__ == "__main__":
    main()
