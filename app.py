#!/usr/bin/env python3
"""Siber101 QR demosu.

Ziyaretçiye tarayıcısının izin istemeden verdiği bilgileri kendi ekranında gösterir.
Büyük ekrana (/ekran) yalnızca anonim toplamlar gider. Hiçbir şey diske yazılmaz,
istek logu tutulmaz; süreç kapanınca her şey silinir.

Sadece Python standart kütüphanesi kullanır.
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import sys
import threading
import time
import urllib.request
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8765"))  # 8080 headscale'in varsayılanı, çakışmasın
IPINFO_TOKEN = os.environ.get("IPINFO_TOKEN", "")
RESET_TOKEN = os.environ.get("RESET_TOKEN", "")
if RESET_TOKEN == "bunu-degistir":  # örnek değer unutulmuşsa sıfırlama kapalı kalsın
    RESET_TOKEN = ""
BASE = Path(__file__).resolve().parent
# Sayfalar static/ altında da, app.py'nin yanında da durabilir
STATIC = BASE / "static" if (BASE / "static" / "index.html").exists() else BASE
MAX_VISITORS = 5000
MAX_CONNECTIONS = 256  # aynı anda işlenen istek sınırı; fazlası hemen kapatılır

# Büyük ekrana sadece bu değerler çıkabilir; istemciden gelen başka her şey "Diğer" olur.
ALLOWED = {
    "os": {"iOS", "Android", "Windows", "macOS", "Linux", "Diğer"},
    "brand": {
        "Apple", "Samsung", "Xiaomi", "Huawei", "Honor", "Oppo", "Realme",
        "Vivo", "Google", "OnePlus", "Tecno", "Diğer Android", "Bilgisayar", "Diğer",
    },
}
# Sayfanın bildirebileceği olaylar; her ziyaretçi her olayı en fazla bir kez sayılır.
# Yazılan metin, sensör verisi ya da hareket kaydı asla gönderilmez, yalnızca olayın adı.
EVENTS = {
    "typed", "deleted", "sent", "sensors", "away", "returning",
    "no_adblock", "outdated", "premium", "replayed",
}
# EasyList'teki genel "$script" kurallarına uyan yollar (index.html ile aynı liste)
BAIT_SCRIPTS = {"/adengine.js", "/admanager.js", "/ad_header.js"}
# Büyük ekrana şehir olarak yalnızca 81 il çıkabilir (başlıklar istemci/vekil kaynaklı,
# serbest metni projeksiyona basmak kötüye kullanıma açık). Eşleşmeyen her şey "Diğer".
PROVINCES = [
    "Adana", "Adıyaman", "Afyonkarahisar", "Ağrı", "Aksaray", "Amasya", "Ankara", "Antalya",
    "Ardahan", "Artvin", "Aydın", "Balıkesir", "Bartın", "Batman", "Bayburt", "Bilecik",
    "Bingöl", "Bitlis", "Bolu", "Burdur", "Bursa", "Çanakkale", "Çankırı", "Çorum", "Denizli",
    "Diyarbakır", "Düzce", "Edirne", "Elazığ", "Erzincan", "Erzurum", "Eskişehir", "Gaziantep",
    "Giresun", "Gümüşhane", "Hakkari", "Hatay", "Iğdır", "Isparta", "İstanbul", "İzmir",
    "Kahramanmaraş", "Karabük", "Karaman", "Kars", "Kastamonu", "Kayseri", "Kilis",
    "Kırıkkale", "Kırklareli", "Kırşehir", "Kocaeli", "Konya", "Kütahya", "Malatya", "Manisa",
    "Mardin", "Mersin", "Muğla", "Muş", "Nevşehir", "Niğde", "Ordu", "Osmaniye", "Rize",
    "Sakarya", "Samsun", "Şanlıurfa", "Siirt", "Sinop", "Şırnak", "Sivas", "Tekirdağ", "Tokat",
    "Trabzon", "Tunceli", "Uşak", "Van", "Yalova", "Yozgat", "Zonguldak",
]
_FOLD = str.maketrans("İIıŞşĞğÜüÖöÇçÂâÎîÛû", "iiissgguuooccaaiiuu")


def fold(name: str) -> str:
    """Karşılaştırma için sadeleştir: "İzmir", "Izmir", "IZMIR ili" -> "izmir"."""
    name = name.translate(_FOLD).lower()
    name = re.sub(r"\b(province|ili|il)\b", "", name)
    return re.sub(r"[^a-z]", "", name)


PROVINCE_BY_KEY = {fold(p): p for p in PROVINCES}
PROVINCE_BY_KEY.update({  # sık görülen eski/ilçe adları
    "izmit": "Kocaeli", "adapazari": "Sakarya", "antakya": "Hatay", "urfa": "Şanlıurfa",
    "afyon": "Afyonkarahisar", "icel": "Mersin", "maras": "Kahramanmaraş",
})


def province(*names: str) -> str:
    for n in names:
        if n and (p := PROVINCE_BY_KEY.get(fold(n))):
            return p
    return "Diğer" if any(names) else "Bilinmiyor"


FRIENDLY_ASN = {
    "9121": "Türk Telekom",
    "20978": "Türk Telekom Mobil",
    "16135": "Turkcell",
    "34984": "Turkcell Superonline",
    "15897": "Vodafone",
    "8517": "ULAKNET (üniversite ağı)",
}

lock = threading.Lock()
seen: set[str] = set()
stats = {k: Counter() for k in ("os", "brand", "isp", "city")}
flags = Counter()
fingerprints = Counter()  # yalnızca kısa özet (hash); ham veri tutulmaz
events = Counter()
events_seen: dict[str, set[str]] = {}
geo_cache: dict[str, dict] = {}

# /api/hit için IP başına jeton kovası. Okul Wi-Fi'ında salonun tamamı tek IP'nin
# arkasında olabilir, o yüzden kova cömert; amaç sadece betikle doldurmayı yavaşlatmak.
BUCKET_SIZE = 40
BUCKET_RATE = 1.0  # saniyede eklenen jeton
buckets: dict[str, tuple[float, float]] = {}


def allow(ip: str, size: float = BUCKET_SIZE, rate: float = BUCKET_RATE) -> bool:
    now = time.monotonic()
    with lock:
        if len(buckets) > 50000:  # bellek sınırı; eski kovalar zaten dolmuş olurdu
            buckets.clear()
        tokens, last = buckets.get(ip, (size, now))
        tokens = min(size, tokens + (now - last) * rate)
        if tokens < 1:
            buckets[ip] = (tokens, now)
            return False
        buckets[ip] = (tokens - 1, now)
        return True


def header(handler, name: str) -> str:
    value = handler.headers.get(name) or ""
    try:  # http.server başlıkları latin-1 çözer; Cloudflare UTF-8 gönderir
        value = value.encode("latin-1").decode("utf-8")
    except UnicodeError:
        pass
    return value.strip()


def valid_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return ""


def behind_proxy(handler) -> bool:
    """Vekil başlıklarına yalnızca bağlantı aynı makineden (cloudflared) geliyorsa güven.
    Sunucu yanlışlıkla dışarıya açılırsa (HOST=0.0.0.0) kimse IP/şehir uyduramaz."""
    try:
        return ipaddress.ip_address(handler.client_address[0]).is_loopback
    except ValueError:
        return False


def client_ip(handler) -> str:
    if behind_proxy(handler):
        ip = valid_ip(header(handler, "CF-Connecting-IP"))
        if not ip:
            ip = valid_ip(header(handler, "X-Forwarded-For").split(",")[0].strip())
        if ip:
            return ip
    return handler.client_address[0]


def tidy_isp(name: str) -> str:
    name = re.sub(r"\b(Anonim Sirketi|A\.?S\.?|Ltd\.?|Inc\.?|LLC)\b", "", str(name), flags=re.I)
    name = re.sub(r"[^\w .,&()'-]", "", name)  # yalnızca düz yazı karakterleri
    return re.sub(r"\s{2,}", " ", name).strip(" ,.-")[:40]


def lookup(ip: str) -> dict:
    with lock:
        if ip in geo_cache:
            return geo_cache[ip]
    info = {"asn": "", "isp": "", "city": ""}
    if ipaddress.ip_address(ip).is_global:  # yerel testte boşuna istek atma
        url = (f"https://api.ipinfo.io/lite/{ip}?token={IPINFO_TOKEN}" if IPINFO_TOKEN
               else f"https://ipinfo.io/{ip}/json")
        try:
            with urllib.request.urlopen(url, timeout=2.5) as resp:
                data = json.load(resp)
            if "as_name" in data:  # ipinfo Lite (token'lı)
                info["asn"] = str(data.get("asn", "")).removeprefix("AS")
                info["isp"] = str(data.get("as_name", ""))
            else:  # token'sız uç nokta
                m = re.match(r"AS(\d+)\s+(.*)", data.get("org", ""))
                if m:
                    info["asn"], info["isp"] = m.group(1), m.group(2)
                info["city"] = str(data.get("city", ""))[:60]
        except Exception:
            # Başarısız sorguyu önbelleğe alma; bir sonraki istekte tekrar denensin
            info["isp"] = "Bilinmiyor"
            return info
    info["isp"] = FRIENDLY_ASN.get(info["asn"]) or tidy_isp(info["isp"]) or "Bilinmiyor"
    with lock:
        if len(geo_cache) > 20000:
            geo_cache.clear()
        geo_cache[ip] = info
    return info


def whoami(handler) -> dict:
    ip = client_ip(handler)
    info = lookup(ip)
    # Cloudflare "Add visitor location headers" açıksa konum buradan gelir
    cf = (lambda n: header(handler, n)[:60]) if behind_proxy(handler) else (lambda n: "")
    return {
        "ip": ip,
        "isp": info["isp"],
        "city": cf("cf-ipcity") or info["city"],
        "region": cf("cf-region"),
        "country": cf("cf-ipcountry")[:2],
    }


def snapshot() -> dict:
    with lock:
        return {
            "total": len(seen),
            **{k: c.most_common(6) for k, c in stats.items()},
            "battery_known": flags["battery_known"],
            "battery_low": flags["battery_low"],
            "dark": flags["dark"],
            "fp_known": sum(fingerprints.values()),
            "fp_unique": sum(1 for n in fingerprints.values() if n == 1),
            "events": dict(events),
        }


def csp_for(html: bytes) -> str:
    """Sayfadaki satır içi <script>/<style> bloklarının hash'leriyle sıkı bir CSP üretir;
    böylece 'unsafe-inline' gerekmez ve enjekte edilen hiçbir betik çalışmaz."""
    def hashes(tag: str) -> str:
        blocks = re.findall(rf"<{tag}>(.*?)</{tag}>".encode(), html, re.S)
        return " ".join(f"'sha256-{base64.b64encode(hashlib.sha256(b).digest()).decode()}'" for b in blocks)
    return (f"default-src 'none'; script-src 'self' {hashes('script')}; style-src {hashes('style')}; "
            "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; "
            "frame-ancestors 'none'")


page_cache: dict[str, tuple[float, bytes, str]] = {}


def load_page(name: str) -> tuple[bytes, str]:
    path = STATIC / name
    mtime = path.stat().st_mtime
    cached = page_cache.get(name)
    if cached and cached[0] == mtime:
        return cached[1], cached[2]
    body = path.read_bytes()
    csp = csp_for(body) if name.endswith(".html") else "default-src 'none'; style-src 'unsafe-inline'"
    page_cache[name] = (mtime, body, csp)
    return body, csp


class Server(ThreadingHTTPServer):
    daemon_threads = True
    slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)  # aşırı yükte yeni bağlantıyı hemen kapat
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    server_version = "siber101"
    sys_version = ""
    timeout = 15  # yavaş/boş bağlantılar thread'leri sonsuza dek tutmasın

    def log_message(self, *args):  # bilerek boş: IP'ler loglanmıyor
        pass

    def _headers(self, code: int, ctype: str, length: int, csp: str = "default-src 'none'; frame-ancestors 'none'"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", csp)
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        # Hareket sensörleri demonun parçası; kalan hassas özellikler kapalı
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.end_headers()

    def send_json(self, obj, code: int = 200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self._headers(code, "application/json; charset=utf-8", len(body))
        self.wfile.write(body)

    def send_file(self, name: str, ctype: str):
        try:
            body, csp = load_page(name)
        except OSError:
            return self.send_json({"error": "bulunamadı"}, 404)
        self._headers(200, ctype, len(body), csp)
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            return self.send_file("index.html", "text/html; charset=utf-8")
        if path == "/ekran":
            return self.send_file("ekran.html", "text/html; charset=utf-8")
        if path in BAIT_SCRIPTS:  # reklam engelleyici yemi; engellenirse sayfa bunu fark eder
            body = f"window.__s101ads&&(window.__s101ads[{json.dumps(path)}]=1);".encode()
            self._headers(200, "text/javascript; charset=utf-8", len(body))
            return self.wfile.write(body)
        if path == "/qr.svg":  # qrencode ile üretilip yanına konursa /ekran'da gösterilir
            return self.send_file("qr.svg", "image/svg+xml")
        if path == "/api/me":
            return self.send_json(whoami(self))
        if path == "/api/stats":
            return self.send_json(snapshot())
        self.send_json({"error": "bulunamadı"}, 404)

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self.send_json({"ok": False}, 400)
        if not 0 <= length <= 2048:
            return self.send_json({"ok": False}, 413)
        body = self.rfile.read(length)

        # Başka sitelerin ziyaretçi tarayıcısı üzerinden sahte istek atmasını engelle:
        # application/json çapraz kaynakta CORS ön kontrolü gerektirir (biz yanıtlamayız),
        # Sec-Fetch-Site de tarayıcının kendisinin söylediği kaynak bilgisidir.
        if self.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
            return self.send_json({"ok": False}, 403)

        if path == "/api/reset":
            if not allow("reset:" + client_ip(self), size=5, rate=0.1):
                return self.send_json({"ok": False}, 429)
            token = self.headers.get("X-Reset-Token", "")
            if not RESET_TOKEN or not hmac.compare_digest(token.encode(), RESET_TOKEN.encode()):
                return self.send_json({"ok": False}, 403)
            with lock:
                seen.clear()
                flags.clear()
                fingerprints.clear()
                events.clear()
                events_seen.clear()
                geo_cache.clear()  # IP adresleri de sunum sonunda bellekten silinsin
                for k in [k for k in buckets if not k.startswith("reset:")]:
                    del buckets[k]  # sıfırlama deneme sınırı sıfırlamayla silinmesin
                for c in stats.values():
                    c.clear()
            return self.send_json({"ok": True})

        if path not in ("/api/hit", "/api/event"):
            return self.send_json({"error": "bulunamadı"}, 404)
        if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
            return self.send_json({"ok": False}, 415)
        try:
            data = json.loads(body)
        except ValueError:
            return self.send_json({"ok": False}, 400)
        if not isinstance(data, dict):
            return self.send_json({"ok": False}, 400)
        cid = data.get("id")
        if not isinstance(cid, str) or not re.fullmatch(r"[a-z0-9]{8,40}", cid):
            return self.send_json({"ok": False}, 400)

        if path == "/api/event":
            # Hız sınırı yok: yalnızca sayılmış ziyaretçilerin olayları kabul edilir ve her biri
            # bir kez sayılır, yani toplam olay sayısı zaten ziyaretçi sayısıyla sınırlı.
            name = data.get("e")
            if not isinstance(name, str) or name not in EVENTS:
                return self.send_json({"ok": False}, 400)
            with lock:
                if cid in seen:
                    done = events_seen.setdefault(cid, set())
                    if name not in done:
                        done.add(name)
                        events[name] += 1
            return self.send_json({"ok": True})
        with lock:
            if cid in seen:
                return self.send_json({"ok": True})
        if not allow(client_ip(self)):
            return self.send_json({"ok": False, "retry": True}, 429)

        me = whoami(self)
        os_name, brand = data.get("os"), data.get("brand")
        battery, fp = data.get("battery"), data.get("fp")
        with lock:
            if cid in seen or len(seen) >= MAX_VISITORS:
                return self.send_json({"ok": True})
            seen.add(cid)
            stats["os"][os_name if isinstance(os_name, str) and os_name in ALLOWED["os"] else "Diğer"] += 1
            stats["brand"][brand if isinstance(brand, str) and brand in ALLOWED["brand"] else "Diğer"] += 1
            stats["isp"][tidy_isp(me["isp"]) or "Bilinmiyor"] += 1
            stats["city"][province(me["city"], me["region"])] += 1
            if isinstance(battery, (int, float)) and not isinstance(battery, bool) and 0 <= battery <= 100:
                flags["battery_known"] += 1
                if battery < 20:
                    flags["battery_low"] += 1
            if data.get("dark") is True:
                flags["dark"] += 1
            if isinstance(fp, str) and re.fullmatch(r"[0-9a-f]{16}", fp):
                fingerprints[fp] += 1
        self.send_json({"ok": True})


if __name__ == "__main__":
    if not RESET_TOKEN:
        print("Uyarı: RESET_TOKEN ayarlı değil, /api/reset kapalı.", file=sys.stderr)
    print(f"Siber101 demo: http://{HOST}:{PORT}  (büyük ekran: /ekran)", flush=True)
    Server((HOST, PORT), Handler).serve_forever()
