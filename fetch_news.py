"""Cyberwire auto-news: reads security RSS feeds and adds new stories to your Firebase database.
Runs on a schedule via GitHub Actions (see news.yml). Uses only the Python standard library."""
import base64, hashlib, html, io, json, re, sys, time, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from PIL import Image

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# (name shown on the site, address, most stories to take per run)
FEEDS = [
    ("CISA / NVD", KEV_URL, 6),                                            # official list of flaws attackers are using
    ("CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml", 4),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", 15),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", 15),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/", 15),
    ("SecurityWeek", "https://www.securityweek.com/feed/", 15),
]
MAX_NEW = 12        # most stories added per run
MAX_AGE_DAYS = 5    # ignore older stories
KEEP = 40           # keep this many bot stories, delete older ones
IMG_MAX = 60000     # biggest picture to store (characters of base64)
DETAIL_CHARS = 800  # length of the longer summary used on the story page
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

def fetch_bytes(url, limit=6000000):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; cyberwire-bot/1.0)", "Accept": "image/*,*/*"})
    with urllib.request.urlopen(req, timeout=25) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError("too big")
    return data

def make_data_url(raw):
    im = Image.open(io.BytesIO(raw))
    if im.width < 200 or im.height < 100:
        return None
    if im.mode in ("RGBA", "LA", "P"):
        im = im.convert("RGBA")
        bg = Image.new("RGB", im.size, (255, 255, 255))
        bg.paste(im, mask=im.split()[-1])
        im = bg
    else:
        im = im.convert("RGB")
    for w, q in ((640, 65), (560, 58), (480, 52), (400, 46), (320, 40)):
        t = im.copy()
        t.thumbnail((w, w))
        buf = io.BytesIO()
        t.save(buf, "JPEG", quality=q, optimize=True)
        b64 = base64.b64encode(buf.getvalue()).decode()
        if len(b64) <= IMG_MAX:
            return "data:image/jpeg;base64," + b64
    return None

# ---------- pictures: an emblem drawn from what the story is about ----------
import os
from PIL import ImageDraw, ImageFont

WHITE = (255, 255, 255)
W, H = 1280, 672
FONT_PATHS = ["/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
              "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf",
              "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"]

def font(size):
    for p in FONT_PATHS:
        try:
            return ImageFont.truetype(p, size)
        except Exception:
            pass
    return ImageFont.load_default(size)

K = 1.5   # icon scale
STROKE = 12

def _t(d, cx, cy):
    p = lambda x, y: (cx + x * K, cy + y * K)
    r = lambda a, b, c, e: (cx + a * K, cy + b * K, cx + c * K, cy + e * K)
    def line(pts):
        pts = [p(*q) for q in pts]
        d.line(pts, fill=WHITE, width=STROKE, joint="curve")
        for x, y in (pts[0], pts[-1]):
            d.ellipse((x - STROKE / 2, y - STROKE / 2, x + STROKE / 2, y + STROKE / 2), fill=WHITE)
    return p, r, line

def ic_padlock(d, cx, cy):
    p, r, line = _t(d, cx, cy)
    d.rounded_rectangle(r(-62, -4, 62, 70), radius=14, outline=WHITE, width=STROKE)
    d.arc(r(-38, -70, 38, 6), 180, 360, fill=WHITE, width=STROKE)
    line([(-38, -32), (-38, -4)]); line([(38, -32), (38, -4)])
    d.ellipse(r(-9, 18, 9, 36), fill=WHITE); line([(0, 30), (0, 52)])

def ic_shield(d, cx, cy):
    p, r, line = _t(d, cx, cy)
    pts = [(0, -72), (58, -50), (55, 8), (0, 72), (-55, 8), (-58, -50), (0, -72)]
    line(pts); line([(-22, 0), (-6, 18), (26, -18)])

def ic_key(d, cx, cy):
    p, r, line = _t(d, cx - 20, cy)
    d.ellipse(r(-78, -34, -10, 34), outline=WHITE, width=STROKE)
    line([(-10, 0), (80, 0)]); line([(50, 0), (50, 26)]); line([(76, 0), (76, 20)])

def ic_envelope(d, cx, cy):
    p, r, line = _t(d, cx, cy)
    d.rounded_rectangle(r(-72, -46, 72, 46), radius=8, outline=WHITE, width=STROKE)
    line([(-72, -46), (0, 12), (72, -46)])

def ic_plane(d, cx, cy):
    p, r, line = _t(d, cx, cy)
    half = [(0, -76), (9, -60), (9, -16), (70, 24), (70, 38), (9, 20), (8, 48), (28, 64), (28, 74), (0, 66)]
    pts = half + [(-x, y) for x, y in reversed(half)]
    d.polygon([p(*q) for q in pts], fill=WHITE)

def ic_card(d, cx, cy):
    p, r, line = _t(d, cx, cy)
    d.rounded_rectangle(r(-74, -48, 74, 48), radius=12, outline=WHITE, width=STROKE)
    d.rectangle(r(-74, -26, 74, -6), fill=WHITE)
    line([(-52, 22), (-8, 22)])

def ic_building(d, cx, cy):
    p, r, line = _t(d, cx, cy)
    line([(-76, -34), (0, -72), (76, -34), (-76, -34)])
    for x in (-52, -17, 17, 52):
        line([(x, -14), (x, 50)])
    line([(-80, 66), (80, 66)])

def ic_database(d, cx, cy):
    p, r, line = _t(d, cx, cy)
    d.ellipse(r(-60, -70, 60, -34), outline=WHITE, width=STROKE)
    for y in (-8, 30):
        d.arc(r(-60, y - 18, 60, y + 18), 0, 180, fill=WHITE, width=STROKE)
    d.arc(r(-60, 52 - 18 + 0, 60, 52 + 18), 0, 180, fill=WHITE, width=STROKE)
    line([(-60, -52), (-60, 52)]); line([(60, -52), (60, 52)])

def ic_code(d, cx, cy):
    p, r, line = _t(d, cx, cy)
    line([(-30, -42), (-72, 0), (-30, 42)]); line([(30, -42), (72, 0), (30, 42)])
    line([(14, -54), (-14, 54)])

def ic_chip(d, cx, cy):
    p, r, line = _t(d, cx, cy)
    d.rounded_rectangle(r(-44, -44, 44, 44), radius=8, outline=WHITE, width=STROKE)
    d.rectangle(r(-16, -16, 16, 16), fill=WHITE)
    for o in (-22, 0, 22):
        line([(o, -44), (o, -72)]); line([(o, 44), (o, 72)])
        line([(-44, o), (-72, o)]); line([(44, o), (72, o)])

def ic_bug(d, cx, cy):
    p, r, line = _t(d, cx, cy)
    d.ellipse(r(-30, -24, 30, 58), outline=WHITE, width=STROKE)
    d.ellipse(r(-16, -54, 16, -22), outline=WHITE, width=STROKE)
    line([(0, -24), (0, 58)])
    line([(-8, -52), (-24, -72)]); line([(8, -52), (24, -72)])
    for sx in (-1, 1):
        line([(sx * 30, -4), (sx * 70, -22)]); line([(sx * 30, 18), (sx * 74, 18)]); line([(sx * 30, 42), (sx * 66, 64)])

def ic_cross(d, cx, cy):
    p, r, line = _t(d, cx, cy)
    d.rounded_rectangle(r(-18, -64, 18, 64), radius=6, fill=WHITE)
    d.rounded_rectangle(r(-64, -18, 64, 18), radius=6, fill=WHITE)

def ic_globe(d, cx, cy):
    p, r, line = _t(d, cx, cy)
    d.ellipse(r(-64, -64, 64, 64), outline=WHITE, width=STROKE)
    d.ellipse(r(-28, -64, 28, 64), outline=WHITE, width=STROKE - 4)
    line([(-64, 0), (64, 0)]); line([(-54, -32), (54, -32)]); line([(-54, 32), (54, 32)])

ICONS = {
    "cross":    (ic_cross,    "HEALTHCARE",  r"hospital|health|patient|medical|clinic"),
    "plane":    (ic_plane,    "AVIATION",    r"airport|airline|flight|passenger|aviation"),
    "card":     (ic_card,     "PAYMENTS",    r"payment|credit card|bank|financ|billing|checkout"),
    "envelope": (ic_envelope, "EMAIL",       r"e-?mail|phishing|inbox|mailbox"),
    "key":      (ic_key,      "CREDENTIALS", r"password|credential|api key|token|secret|login|account takeover"),
    "padlock":  (ic_padlock,  "RANSOMWARE",  r"ransom|extortion|encrypt|lockbit|leak site"),
    "building": (ic_building, "GOVERNMENT",  r"government|agency|ministry|department|military|cyber command|court|police|senate|congress"),
    "database": (ic_database, "DATA & CLOUD", r"database|cloud|server|aws|backup|storage|data center|bucket"),
    "code":     (ic_code,     "SOFTWARE",    r"github|software|pipeline|supply chain|developer|npm|package|open-source|source code|repositor"),
    "chip":     (ic_chip,     "AI & HARDWARE", r"\bai\b|artificial|llm|model|chip|firmware|processor|gpu"),
    "bug":      (ic_bug,      "VULNERABILITY", r"vulnerab|cve-\d|zero-day|0-day|exploit|patch|malware|trojan|botnet|backdoor|stealer|spyware"),
    "globe":    (ic_globe,    "WORLD",       r"global|international|nation-state|china|russia|europe|worldwide"),
    "shield":   (ic_shield,   "SECURITY",    r""),
}
FALLBACK = {"breach": "shield", "malware": "bug", "vulnerability": "bug", "policy": "building", "research": "globe", "other": "shield"}
PHOTO_QUERY = {"cross": "hospital corridor", "plane": "airport terminal", "card": "credit card payment", "envelope": "email inbox laptop",
    "key": "padlock keys", "padlock": "padlock chain", "building": "government building", "database": "server room data center",
    "code": "programming code screen", "chip": "circuit board processor", "bug": "dark code screen", "globe": "world map network", "shield": "cyber security lock"}

def pick_icon(text, tag):
    t = text.lower()
    best, score = None, 0
    for name, (_, _, pat) in ICONS.items():
        if not pat:
            continue
        n = len(re.findall(pat, t))
        if n > score:
            best, score = name, n
    return best or FALLBACK.get(tag, "shield")

def emblem(icon, tag):
    img = Image.new("RGB", (W, H), (0, 0, 0))
    d = ImageDraw.Draw(img)
    for x in range(0, W, 64):
        d.line([(x, 0), (x, H)], fill=(20, 20, 20), width=2)
    for y in range(0, H, 64):
        d.line([(0, y), (W, y)], fill=(20, 20, 20), width=2)
    cx, cy, R = 340, H // 2, 240
    d.ellipse((cx - R, cy - R, cx + R, cy + R), fill=(0, 0, 0), outline=WHITE, width=8)
    d.ellipse((cx - R - 18, cy - R - 18, cx + R + 18, cy + R + 18), outline=(90, 90, 90), width=2)
    fn, label, _ = ICONS[icon]
    fn(d, cx, cy)
    x0, maxw = 690, 530
    f = font(30)
    xx = x0
    for ch in tag.upper():
        d.text((xx, 214), ch, font=f, fill=(150, 150, 150))
        xx += d.textlength(ch, font=f) + 9
    size = 86
    while size > 38 and d.textlength(label, font=font(size)) > maxw:
        size -= 4
    d.text((x0, 262), label, font=font(size), fill=WHITE)
    d.rectangle((x0, 262 + size + 34, x0 + 96, 262 + size + 40), fill=WHITE)
    d.text((x0, 262 + size + 64), "cyberwire", font=font(30), fill=(120, 120, 120))
    img = img.resize((640, 336), Image.LANCZOS)
    buf = io.BytesIO(); img.save(buf, "PNG")
    return buf.getvalue()

PIX_CACHE = {}

def pixabay_photo(icon, post_key, api_key):
    if icon not in PIX_CACHE:
        q = urllib.parse.urlencode({"key": api_key, "q": PHOTO_QUERY.get(icon, "cyber security"), "image_type": "photo",
            "orientation": "horizontal", "safesearch": "true", "per_page": 10})
        req = urllib.request.Request("https://pixabay.com/api/?" + q, headers={"User-Agent": "cyberwire-bot/1.0"})
        PIX_CACHE[icon] = json.loads(urllib.request.urlopen(req, timeout=25).read()).get("hits") or []
    hits = PIX_CACHE[icon]
    if not hits:
        return None
    pick = hits[int(hashlib.sha1(post_key.encode()).hexdigest(), 16) % len(hits)]
    data = make_data_url(fetch_bytes(pick["webformatURL"]))
    return (data, "Photo by " + clean(pick.get("user", "a contributor"))[:40] + " on Pixabay") if data else None

def pexels_photo(icon, post_key, api_key):
    q = urllib.parse.urlencode({"query": PHOTO_QUERY.get(icon, "cyber security"), "per_page": 8, "orientation": "landscape"})
    req = urllib.request.Request("https://api.pexels.com/v1/search?" + q,
        headers={"Authorization": api_key, "User-Agent": "cyberwire-bot/1.0"})
    photos = json.loads(urllib.request.urlopen(req, timeout=25).read()).get("photos") or []
    if not photos:
        return None
    pick = photos[int(hashlib.sha1(post_key.encode()).hexdigest(), 16) % len(photos)]
    data = make_data_url(fetch_bytes(pick["src"]["large"]))
    return (data, "Photo from Pexels") if data else None

def get_picture(text, tag, post_key):
    """Returns (jpeg data url or None, credit line)."""
    icon = pick_icon(text, tag)
    for env, fn in (("PIXABAY_KEY", pixabay_photo), ("PEXELS_KEY", pexels_photo)):
        k = os.environ.get(env, "").strip()
        if not k:
            continue
        try:
            got = fn(icon, post_key, k)
            if got:
                return got
        except Exception as e:
            print(env.split("_")[0].lower(), "photo failed, using emblem:", e)
    try:
        return make_data_url(emblem(icon, tag)), ""
    except Exception as e:
        print("emblem failed:", e)
        return None, ""

def kev_items(raw):
    """Turns CISA's Known Exploited Vulnerabilities catalog (official US government data) into stories."""
    vulns = sorted(json.loads(raw).get("vulnerabilities", []), key=lambda v: v.get("dateAdded", ""), reverse=True)[:15]
    out = []
    for v in vulns:
        cve, vendor, prod = v.get("cveID", ""), v.get("vendorProject", ""), v.get("product", "")
        added = v.get("dateAdded", "")
        if not cve or not added:
            continue
        short = (v.get("shortDescription") or "").strip()
        parts = [short]
        parts.append("CISA added " + cve + " to its Known Exploited Vulnerabilities catalog on " + added +
                     ", which means attackers have been seen using it in real attacks.")
        if v.get("requiredAction"):
            parts.append("Recommended action: " + v["requiredAction"].strip().rstrip(".") + ".")
        if v.get("dueDate"):
            parts.append("US federal agencies were told to fix it by " + v["dueDate"] + ".")
        rw = v.get("knownRansomwareCampaignUse")
        if rw == "Known":
            parts.append("It is known to have been used in ransomware campaigns.")
        elif rw == "Unknown":
            parts.append("Use in ransomware campaigns is not currently known.")
        out.append({"title": ("CISA adds " + (vendor + " " + prod).strip() + " flaw " + cve + " to its exploited-vulnerabilities list")[:140],
                    "link": "https://nvd.nist.gov/vuln/detail/" + cve, "date": added + "T00:00:00+00:00",
                    "desc": short, "enc": " ".join(p for p in parts if p)})
    return out

def tidy(s):
    s = re.sub(r"\s*The post .{0,200}? appeared first on .{0,120}$", "", s)
    s = re.sub(r"\s*\[(?:…|\.\.\.)\]", "", s)
    return s.strip()

def excerpt(s, limit):
    if len(s) <= limit:
        return s
    cut = s[:limit]
    m = max(cut.rfind(". "), cut.rfind("! "), cut.rfind("? "))
    if m > limit * 0.5:
        return cut[:m + 1]
    return cut.rsplit(" ", 1)[0] + "…"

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
            elif n == "encoded":
                d.setdefault("enc", ch.text or "")
            elif n in ("content", "thumbnail") and ch.get("url"):
                d.setdefault("img", ch.get("url"))
            elif n == "enclosure" and ch.get("url") and (ch.get("type") or "").startswith("image"):
                d.setdefault("img", ch.get("url"))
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
    for src, url, limit in FEEDS:
        try:
            items = kev_items(http(url)) if url == KEV_URL else parse(http(url))
        except Exception as e:
            print("skipped", src, "-", e); continue
        for d in items[:limit]:
            link = (d.get("link") or "").strip()
            title = clean(d.get("title"))[:140]
            if not link.startswith("https://") or not title:
                continue
            h = hashlib.sha1(link.encode()).hexdigest()[:8]
            ts = to_ms(d.get("date"))
            if h in seen or ts < cutoff:
                continue
            seen.add(h)
            base = tidy(clean(d.get("desc")))
            full = tidy(clean(d.get("enc")))
            text = max([base, full], key=len)
            detail = excerpt(text, DETAIL_CHARS)
            desc = excerpt(base or text, EXCERPT) if EXCERPT else ""
            body = (desc + "\n\n" if desc else "") + "Source: " + src
            key = "bot-" + b36(ts) + "-" + h
            found.append((ts, key, {"id": key, "title": title, "body": body,
                "tag": guess_tag(title + " " + detail), "source": link, "detail": detail, "img": "",
                "by": "bot", "owner": "bot", "createdAt": ts, "edited": False}, d, link))
    found.sort(reverse=True)
    failed = 0
    added = []
    for ts, key, entry, d, link in found[:MAX_NEW]:
        try:
            pic, credit = get_picture(entry["title"] + " " + clean(d.get("desc")), entry["tag"], key)
            if credit:
                entry["body"] += "\n" + credit
            if pic:
                http(db + "/pimg/" + key + ".json", "PUT", json.dumps(pic).encode())
                entry["hasImg"] = True
            http(db + "/posts/" + key + ".json", "PUT", json.dumps(entry).encode())
            added.append(key); print("added:", entry["title"], "(with picture)" if entry.get("hasImg") else "(no picture)")
        except Exception as e:
            failed += 1; print("could not add", key, "-", e)
    bots = sorted([k for k in existing if k.startswith("bot-")] + added, reverse=True)
    for key in bots[KEEP:]:
        try:
            http(db + "/posts/" + key + ".json", "DELETE")
            http(db + "/pimg/" + key + ".json", "DELETE"); print("removed old:", key)
        except Exception as e:
            print("could not remove", key, "-", e)
    print("done:", len(added), "added,", failed, "failed")
    sys.exit(1 if failed else 0)

if __name__ == "__main__":
    main()
