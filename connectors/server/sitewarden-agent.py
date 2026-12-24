#!/usr/bin/env python3
"""SiteWarden server agent.

Reads your web server's access log and reports visits and attacks to your
SiteWarden account. For Nginx, Apache and Caddy, on any Linux server with
Python 3.6 or newer. One file, nothing else to install.

    sudo python3 sitewarden-agent.py install     set it up and keep it running
    sudo sitewarden-agent status                 is it working?
    sudo sitewarden-agent check                  try your log and connection now
    sudo sitewarden-agent uninstall              remove it again
    python3 sitewarden-agent.py run              run in the foreground (containers)

It only reads. Passwords, tokens, email addresses and card numbers in page
addresses are removed before anything leaves your server.

MIT licence. https://github.com/maruftak/sitewarden
"""

import argparse
import base64
import binascii
import configparser
import datetime
import email.utils
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

VERSION = "1.0.0"

CONFIG = "/etc/sitewarden/agent.conf"
STATE = "/var/lib/sitewarden/state.json"
HOME = "/usr/local/lib/sitewarden"
COMMAND = "/usr/local/bin/sitewarden-agent"
UNIT = "/etc/systemd/system/sitewarden-agent.service"
VERIFY_FILE = ".well-known/sitewarden-verify.txt"

# Seconds between deliveries of ordinary visits, and of anything that looks wrong.
EVERY = 60
EVERY_URGENT = 15
# The service takes at most 100 events and 256 KB at once.
BATCH_MAX = 100
BATCH_BYTES = 200000
# Events kept while the service can't be reached.
KEEP = 5000
# Lines older than this say nothing about now.
STALE_S = 15 * 60
LONGEST_WAIT = 900
QUERY_MAX = 1024

LIKELY_LOGS = (
    "/var/log/nginx",
    "/var/log/apache2",
    "/var/log/httpd",
    "/var/log/caddy",
    "/usr/local/apache/domlogs",
    "/var/www/vhosts",
)


# --- What every SiteWarden connector does the same way ---------------------
# The TypeScript and PHP connectors implement the same rules. Shared test
# vectors (packages/shared/test/vectors) keep them in step.

REDACTED = "[REDACTED]"
ANYWHERE = re.compile(
    r"passw|passphrase|passcode|secret|token|apikey|accesskey|privatekey|sessid|sessionid"
    r"|credential|creditcard|cardnumber|signature|bearer|email|passport"
)
WORDS = frozenset(
    "pass pwd auth authorization session sess sid jwt card cvv cvc csc pan iban otp totp pin sig"
    " mail phone mobile tel telephone ssn dob birthday birthdate".split()
)
VAGUE = frozenset(("key", "code"))
QUALIFIERS = frozenset(
    "api access private secret license licence reset activation activate auth verification verify"
    " confirm confirmation login sms security backup recovery invite invitation oauth".split()
)
JWT = re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*", re.ASCII)
EMAIL = re.compile(
    r"[a-z0-9._+-]{1,64}(?:@|%40)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,4}", re.IGNORECASE
)
CARD = re.compile(r"\b\d(?:(?:[ +-]|%20)?\d){12,18}\b", re.ASCII)

CLOUDFLARE = [
    ipaddress.ip_network(n)
    for n in (
        "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18"
        " 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17"
        " 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22"
        " 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32"
        " 2a06:98c0::/29 2c0f:f248::/32"
    ).split()
]
LOCAL = [
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10"
        " ::1/128 fc00::/7 fe80::/10"
    ).split()
]

ODD = re.compile(
    r"['\"<>;(){}`$\\]|\.\.|%2e%2e|%27|%22|%3c|%3e|%00|union\s|select\s|<script|jndi:",
    re.IGNORECASE,
)
BARE_LOGIC = re.compile(
    r"\b(or|and)\s+(not\s+)?\d+\s*(=|like\b)|\border\s+by\s+\d", re.IGNORECASE | re.ASCII
)


def read_code(code):
    """The endpoint and keys in a connection code, or None if it isn't a whole one."""
    m = re.match(r"^sw1\.([A-Za-z0-9_-]{1,2000})\.([0-9a-f]{8})\Z", re.sub(r"\s+", "", code))
    if not m or "%08x" % (zlib.crc32(m.group(1).encode("ascii")) & 0xFFFFFFFF) != m.group(2):
        return None
    try:
        padded = m.group(1) + "=" * (-len(m.group(1)) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        endpoint, site_key, secret_key = data["e"], data["k"], data["s"]
        url = urllib.parse.urlsplit(endpoint)
        local = url.hostname in ("localhost", "127.0.0.1", "::1")
        port = ":%d" % url.port if url.port else ""
    except (ValueError, KeyError, TypeError, binascii.Error):
        return None
    if url.scheme != "https" and not (url.scheme == "http" and local):
        return None
    if not url.hostname or url.username is not None:
        return None
    if not re.match(r"^pk_live_[0-9a-f]{24}\Z", str(site_key)):
        return None
    if not re.match(r"^sk_live_[A-Za-z0-9_-]{20,128}\Z", str(secret_key)):
        return None
    host = "[%s]" % url.hostname if ":" in url.hostname else url.hostname
    token = data.get("v")
    plain = isinstance(token, str) and re.match(r"^[A-Za-z0-9_-]{8,128}\Z", token)
    return {
        "endpoint": "%s://%s%s" % (url.scheme, host, port),
        "site_key": site_key,
        "secret_key": secret_key,
        "verify_token": token if plain else "",
    }


def signed_headers(site, body, now_ms):
    """Headers that prove a call comes from this site."""
    key = hashlib.sha256(site["secret_key"].encode("utf-8")).hexdigest().encode("ascii")
    timestamp = "%d" % now_ms
    signature = hmac.new(key, timestamp.encode("ascii") + b"." + body, hashlib.sha256)
    return {
        "X-Source": "logs",
        "X-Site-Key": site["site_key"],
        "X-Timestamp": timestamp,
        "X-Signature": signature.hexdigest(),
    }


def truncate(text, limit):
    """At most `limit` bytes of UTF-8, without splitting a character."""
    raw = text.encode("utf-8", "replace")
    return text if len(raw) <= limit else raw[:limit].decode("utf-8", "ignore")


def unquote(text):
    return urllib.parse.unquote(text.replace("+", " "), errors="replace")


def sensitive_key(raw):
    """Whether a parameter's name says its value is private.

    Word by word: "api_key" is, "keyword" isn't. Hiding a search box's value
    would hide every attack sent through it.
    """
    key = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", unquote(raw)[:128]).lower()
    words = [w for w in re.split(r"[^a-z0-9]+", key) if w]
    if ANYWHERE.search("".join(words)):
        return True
    found = set(words)
    if found & WORDS:
        return True
    return bool(found & VAGUE) and (len(words) == 1 or bool(found & QUALIFIERS))


def luhn(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def redact_value(value):
    value = JWT.sub(REDACTED, value)
    value = EMAIL.sub(REDACTED, value)
    return CARD.sub(
        lambda m: REDACTED if luhn(re.sub(r"%20|\D", "", m.group(0))) else m.group(0), value
    )


def redact_query(query):
    """A query string with private values replaced; attack payloads are kept."""
    query = query[1:] if query.startswith("?") else query
    if not query:
        return ""
    pairs = []
    for pair in truncate(query, QUERY_MAX * 4).split("&"):
        key, eq, value = pair.partition("=")
        if not eq:
            pairs.append(redact_value(pair))
        else:
            pairs.append(key + "=" + (REDACTED if sensitive_key(key) else redact_value(value)))
    return truncate("&".join(pairs), QUERY_MAX)


def parse_ip(text):
    text = text.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        ip = ipaddress.ip_address(re.sub(r"%.*$", "", text))
    except ValueError:
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped or ip


def in_any(ip, networks):
    return any(ip.version == n.version and ip in n for n in networks)


def visitor(remote, header):
    """Whose request it was: (address, whether Cloudflare handed it to us).

    A forwarding header counts only when the machine that handed us the
    request is one that sets it. Anyone else can put any address in it.
    """
    peer = parse_ip(remote or "")
    if peer is None:
        return "unknown", False

    def cloudflare(proxy):
        named = parse_ip(header("cf-connecting-ip") or "")
        return str(named or proxy), True

    if in_any(peer, CLOUDFLARE):
        return cloudflare(peer)
    if in_any(peer, LOCAL):
        # Read from the right, the end our own proxy wrote.
        for hop in reversed((header("x-forwarded-for") or "").split(",")[-20:]):
            ip = parse_ip(hop)
            if ip is None:
                break
            if in_any(ip, LOCAL):
                continue
            return cloudflare(ip) if in_any(ip, CLOUDFLARE) else (str(ip), False)
        real = parse_ip(header("x-real-ip") or "")
        if real is not None and not in_any(real, LOCAL):
            return str(real), False
    return str(peer), False


def looks_odd(text):
    if not text:
        return False
    plain = text + " " + unquote(text)
    return bool(ODD.search(plain) or BARE_LOGIC.search(plain))


def needs_detail(event):
    """Worth sending whole. Everything else is folded into counts."""
    if event["type"] != "request" or event.get("status", 200) >= 400:
        return True
    if event.get("method", "GET").upper() not in ("GET", "HEAD", "OPTIONS"):
        return True
    return looks_odd(event.get("query")) or looks_odd(event.get("path"))


def is_urgent(event):
    """Refusals, and anything that looks like an attack, are reported within seconds."""
    return event["status"] in (401, 403) or looks_odd(event.get("query")) or looks_odd(event["path"])


FOLD_ON = ("ip", "method", "path", "status", "ua", "country")


def fold(events):
    """Repeats of a routine request become one event with a count and a span."""
    out = []
    buckets = {}
    for event in events:
        if needs_detail(event):
            out.append(event)
            continue
        key = tuple(event.get(f) for f in FOLD_ON)
        count, span = event.get("count", 1), event.get("spanMs", 0)
        first = buckets.get(key)
        if first is None:
            first = {k: v for k, v in event.items() if k != "query"}
            first["count"] = count
            buckets[key] = first
            out.append(first)
            continue
        first["count"] += count
        end = max(first["ts"] + first.get("spanMs", 0), event["ts"] + span)
        first["ts"] = min(first["ts"], event["ts"])
        first["spanMs"] = min(3600000, end - first["ts"])
    return out


def batches(events):
    """Calls the service accepts: few enough events, few enough bytes."""
    batch, size = [], 0
    for event in events:
        length = len(json.dumps(event, separators=(",", ":"))) + 1
        if batch and (len(batch) >= BATCH_MAX or size + length > BATCH_BYTES):
            yield batch
            batch, size = [], 0
        batch.append(event)
        size += length
    if batch:
        yield batch


# --- Reading access logs ----------------------------------------------------

# Nginx and Apache "combined", with or without a leading "host:port", and with
# anything after it. Quotes inside a field are escaped as \" (Apache, Nginx
# json-style) or \x22 (Nginx).
QUOTED = r'"((?:[^"\\]|\\.)*)"'
LINE = re.compile(
    r"^(?:(?P<vhost>[^\s:]+):\d+ )?(?P<ip>[0-9A-Fa-f.:]+) \S+ (?P<user>.*?) "
    r"\[(?P<time>[^\]]{20,30})\] " + QUOTED + r" (?P<status>\d{3}) (?P<bytes>\d+|-)"
    r"(?: " + QUOTED + r" " + QUOTED + r")?(?P<rest>.*)$"
)
REQUEST = re.compile(r"^([A-Z][A-Z_-]{0,19}) (\S.*?)(?: (HTTP/[0-9.]+))?$")
ESCAPE = re.compile(r'\\(?:x([0-9A-Fa-f]{2})|(["\\ntrbfv]))')
SIMPLE = {'"': '"', "\\": "\\", "n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v"}
MONTHS = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}


def unescape(text):
    if "\\" not in text:
        return text
    raw = ESCAPE.sub(lambda m: chr(int(m.group(1), 16)) if m.group(1) else SIMPLE[m.group(2)], text)
    try:
        # \xc3\xa9 is one character in two bytes.
        return raw.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return raw


def log_time(text):
    """Seconds since 1970 for "24/Dec/2026:06:52:16 +0000", or None."""
    m = re.match(r"^(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$", text)
    if not m or m.group(2) not in MONTHS:
        return None
    day, month, year = int(m.group(1)), MONTHS[m.group(2)], int(m.group(3))
    try:
        when = datetime.datetime(
            year,
            month,
            day,
            int(m.group(4)),
            int(m.group(5)),
            min(59, int(m.group(6))),
            tzinfo=datetime.timezone.utc,
        )
    except ValueError:
        return None
    offset = (int(m.group(8)) * 60 + int(m.group(9))) * 60
    return when.timestamp() - (offset if m.group(7) == "+" else -offset)


def event_of(ip, header, when, method, target, status, ua, size, logins, duration_ms=None):
    address, via_cloudflare = visitor(ip, header)
    if via_cloudflare and header("cf-connecting-ip") is None:
        # Cloudflare writes the visitor at the end of X-Forwarded-For. Without
        # that the log holds Cloudflare's address, and blaming it would blame everyone.
        named = parse_ip((header("x-forwarded-for") or "").split(",")[-1])
        address = str(named) if named and not in_any(named, CLOUDFLARE + LOCAL) else "unknown"
    # Attack tools also send whole addresses: "GET http://example.com/x".
    target = re.sub(r"^https?://[^/?#]*", "", target, flags=re.IGNORECASE)
    path, _, query = target.partition("?")
    event = {
        "type": "request",
        "ts": int(when * 1000),
        "ip": address,
        "method": method[:16],
        "path": truncate(path or "/", 2048),
        "status": status,
        "ua": truncate(ua, 512),
    }
    if query:
        event["query"] = redact_query(query)
    if size is not None:
        event["bytes"] = size
    if duration_ms is not None:
        event["durationMs"] = duration_ms
    if logins and (path.rstrip("/").lower() or "/") in logins:
        event["loginPage"] = True
    return event


def parse_json_line(line, logins):
    """Caddy's log, which is JSON."""
    try:
        data = json.loads(line)
        req = data["request"]
        status = int(data["status"])
        headers = {k.lower(): v for k, v in (req.get("headers") or {}).items()}

        def header(name):
            value = headers.get(name)
            return ", ".join(value) if isinstance(value, list) else value

        when = data["ts"]
        if isinstance(when, str):
            when = datetime.datetime.strptime(when[:19], "%Y-%m-%dT%H:%M:%S")
            when = when.replace(tzinfo=datetime.timezone.utc).timestamp()
        duration = data.get("duration")
        return event_of(
            req.get("remote_ip") or str(req.get("remote_addr", "")).rpartition(":")[0],
            header,
            float(when),
            str(req["method"]),
            str(req["uri"]),
            status,
            header("user-agent") or "",
            int(data.get("size") or 0),
            logins,
            round(float(duration) * 1000, 1) if isinstance(duration, (int, float)) else None,
        )
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def parse_line(line, logins=frozenset(), host=None):
    """One line of an access log as an event.

    None if it can't be read, False if it's about another website on this server.
    """
    line = line.rstrip("\r\n")
    if line.startswith("{"):
        return parse_json_line(line, logins)
    m = LINE.match(line)
    if not m:
        return None
    if host and "." in host and m.group("vhost") and not same_site(m.group("vhost"), host):
        return False
    when = log_time(m.group("time"))
    if when is None:
        return None
    request, _referrer, agent = m.group(5), m.group(8), m.group(9)
    req = REQUEST.match(unescape(request))
    # Not HTTP at all: a scanner speaking TLS or something else to the port.
    method, target = (req.group(1), req.group(2)) if req else ("INVALID", "/")
    # Nginx's own packages end the line with the X-Forwarded-For header.
    extra = re.search(QUOTED + r"\s*$", m.group("rest"))
    forwarded = unescape(extra.group(1)) if extra else None
    ua = unescape(agent or "")
    return event_of(
        m.group("ip"),
        lambda name: forwarded if name == "x-forwarded-for" and forwarded != "-" else None,
        when,
        method,
        target,
        int(m.group("status")),
        "" if ua == "-" else ua,
        0 if m.group("bytes") == "-" else int(m.group("bytes")),
        logins,
    )


def same_site(a, b):
    def bare(name):
        name = name.lower().rstrip(".")
        return name[4:] if name.startswith("www.") else name

    return bare(a) == bare(b)


class Tail:
    """Follows one log file across restarts and rotation."""

    def __init__(self, path, saved=None):
        self.path = path
        self.file = None
        self.inode = None
        self.partial = b""
        try:
            info = os.stat(path)
        except OSError:
            return
        self._open()
        if saved and saved.get("inode") == info.st_ino and saved.get("offset", 0) <= info.st_size:
            self.file.seek(saved["offset"])
        else:
            # The first time, what's already there is history.
            self.file.seek(0, os.SEEK_END)

    def _open(self):
        self.file = open(self.path, "rb")
        self.inode = os.fstat(self.file.fileno()).st_ino
        self.partial = b""

    def close(self):
        if self.file:
            self.file.close()

    def position(self):
        if self.file is None:
            return None
        return {"inode": self.inode, "offset": self.file.tell() - len(self.partial)}

    def _read(self, limit):
        lines = []
        while len(lines) < limit:
            chunk = self.file.read(65536)
            if not chunk:
                break
            whole = (self.partial + chunk).split(b"\n")
            self.partial = whole.pop()
            lines.extend(whole)
            if len(self.partial) > 65536:
                # One endless line: keep nothing of it.
                self.partial = b""
        return lines

    def lines(self, limit=20000):
        """New whole lines. Never waits."""
        if self.file is None:
            try:
                self._open()
            except OSError:
                return []
        lines = self._read(limit)
        if len(lines) >= limit:
            return self._text(lines)
        try:
            info = os.stat(self.path)
        except OSError:
            return self._text(lines)
        if info.st_ino != self.inode:
            # Rotated: the rest of the old file was just read.
            self.file.close()
            self._open()
            lines += self._read(limit)
        elif info.st_size < self.file.tell():
            # Emptied in place (copytruncate).
            self.file.seek(0)
            self.partial = b""
            lines += self._read(limit)
        return self._text(lines)

    @staticmethod
    def _text(lines):
        return [line.decode("utf-8", "replace") for line in lines]


# --- Talking to the service -------------------------------------------------


class Service:
    """Signed calls for one site."""

    def __init__(self, site):
        self.site = site
        # Milliseconds this server's clock is behind, learned if a call is refused for it.
        self.skew = 0

    def call(self, method, path, body=b"", again=False):
        """(status, error): status 0 when the service can't be reached."""
        now = time.time() * 1000 + self.skew
        headers = signed_headers(self.site, body, now)
        headers["User-Agent"] = "SiteWarden-Agent/" + VERSION
        if body:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self.site["endpoint"] + path, data=body or None, headers=headers, method=method
        )
        try:
            with OPENER.open(request, timeout=10) as response:
                response.read(262144)
                return response.status, ""
        except urllib.error.HTTPError as err:
            try:
                error = str(json.loads(err.read(65536).decode("utf-8")).get("error", ""))[:40]
            except (ValueError, AttributeError, OSError):
                error = ""
            if err.code == 401 and error == "stale" and not again:
                theirs = email.utils.parsedate_tz(err.headers.get("Date", ""))
                if theirs:
                    self.skew = int((email.utils.mktime_tz(theirs) - time.time()) * 1000)
                    return self.call(method, path, body, True)
            return err.code, error or "status_%d" % err.code
        except (OSError, ssl.SSLError, ValueError, TypeError) as err:
            return 0, "unreachable: %s" % (getattr(err, "reason", None) or err)

    def send(self, events):
        """Whether the events are dealt with (delivered, or never deliverable), and any error."""
        if self.skew:
            events = [dict(e, ts=e["ts"] + self.skew) for e in events]
        body = json.dumps({"events": events}, separators=(",", ":")).encode("ascii")
        status, error = self.call("POST", "/v1/events", body)
        if status in (200, 202):
            return True, ""
        if status in (400, 413):
            return True, error
        return False, error

    def check(self):
        status, error = self.call("GET", "/v1/blocklist")
        return "ok" if status == 200 else error


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A signed call goes where it was signed for, or nowhere."""

    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)

EXPLAIN = {
    "ok": "Connected.",
    "unknown_key": "SiteWarden needs to confirm that this website is yours first. "
    'Go back to its Connect page and press "Check now".',
    "bad_signature": "The secret in this connection code isn't valid any more. "
    "Get a new code from the website's Connect page.",
    "stale": "This server's clock is wrong. Turn on time synchronisation (timedatectl set-ntp true).",
}


def explain(error):
    return EXPLAIN.get(error) or "SiteWarden can't be reached right now (%s). It keeps trying." % error


class Watcher:
    """Everything about one website: its logs, what waits to be sent, and when."""

    def __init__(self, name, options, saved):
        self.name = name
        self.service = Service(options["site"])
        self.logins = options["logins"]
        self.tails = [Tail(p, (saved.get("logs") or {}).get(p)) for p in options["logs"]]
        self.waiting = []
        self.urgent = False
        self.delivered_at = 0
        self.not_before = 0
        self.failures = 0
        self.sent = saved.get("sent", 0)
        self.last = saved.get("last", 0)
        self.error = ""
        self.unreadable = 0

    def read(self, now):
        for tail in self.tails:
            for line in tail.lines():
                if not line.strip():
                    continue
                event = parse_line(line, self.logins, self.name)
                if event is None:
                    self.unreadable += 1
                elif event and event["ts"] / 1000 > now - STALE_S:
                    self.waiting.append(event)
                    self.urgent = self.urgent or is_urgent(event)
        if len(self.waiting) > KEEP:
            self.waiting = fold(self.waiting)[-KEEP:]

    def due(self, now):
        """When the next delivery may start: sooner if something looks wrong."""
        if not self.waiting or now < self.not_before:
            return False
        return now >= self.delivered_at + (EVERY_URGENT if self.urgent else EVERY)

    def deliver(self, now, last_chance=False):
        """Sends what is waiting, if it's time. Returns whether anything was tried."""
        if not self.due(now) and not (last_chance and self.waiting):
            return False
        todo = list(batches(fold(self.waiting)))
        self.waiting, self.urgent, self.delivered_at = [], False, now
        while todo:
            done, error = self.service.send(todo[0])
            if not done:
                self.failures += 1
                self.not_before = now + min(LONGEST_WAIT, 15 * 2 ** min(10, self.failures - 1))
                self.waiting = [event for batch in todo for event in batch]
                self.urgent = True
                if error != self.error:
                    log("%s: %s" % (self.name, explain(error)))
                self.error = error
                return True
            self.sent += len(todo.pop(0))
            self.last = now
        if self.failures:
            log("%s: reporting again." % self.name)
        self.failures, self.error = 0, ""
        return True

    def saved(self):
        return {
            "logs": {t.path: t.position() for t in self.tails if t.position()},
            "sent": self.sent,
            "last": self.last,
            "error": self.error,
            "waiting": len(self.waiting),
            "unreadable": self.unreadable,
        }


# --- Settings ---------------------------------------------------------------


class Problem(Exception):
    """Something the person running this can put right."""


def log(message):
    sys.stderr.write(message + "\n")
    sys.stderr.flush()


def split(value):
    return [v.strip() for v in re.split(r"[\n,]", value or "") if v.strip()]


def load(path):
    """Websites from the settings file, or from the environment (containers)."""
    sites = {}
    if os.environ.get("SITEWARDEN_CODE"):
        sites["website"] = {
            "code": os.environ["SITEWARDEN_CODE"],
            "logs": os.environ.get("SITEWARDEN_LOGS", ""),
            "login_paths": os.environ.get("SITEWARDEN_LOGIN_PATHS", ""),
        }
    else:
        parser = configparser.ConfigParser(interpolation=None)
        try:
            with open(path, encoding="utf-8") as f:
                parser.read_file(f)
        except OSError as err:
            raise Problem(
                "Can't read %s (%s). Set it up first: sudo python3 sitewarden-agent.py install"
                % (path, err.strerror)
            )
        except configparser.Error as err:
            raise Problem("%s isn't valid: %s" % (path, err))
        sites = {name: dict(parser.items(name)) for name in parser.sections()}
    out = {}
    for name, o in sites.items():
        site = read_code(o.get("code", ""))
        if not site:
            raise Problem(
                "%s: the connection code isn't complete. Copy all of it again: it starts with sw1."
                % name
            )
        logs = split(o.get("logs"))
        if not logs:
            raise Problem("%s: no access log is set." % name)
        logins = {p.rstrip("/").lower() or "/" for p in split(o.get("login_paths"))}
        out[name] = {"site": site, "logs": logs, "logins": frozenset(logins)}
    if not out:
        raise Problem("No website is set up in %s." % path)
    return out


def read_state(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_state(path, data):
    tmp = path + ".new"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f)
        os.replace(tmp, path)
    except OSError:
        pass


# --- Commands ---------------------------------------------------------------


def run(args):
    sites = load(args.config)
    before = read_state(args.state)
    watchers = [Watcher(n, o, before.get(n, {})) for n, o in sites.items()]
    for w in watchers:
        for t in w.tails:
            log("%s: reading %s%s" % (w.name, t.path, "" if t.file else " (not there yet)"))
    stopping = []
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stopping.append(True))
    saved_at = 0
    while True:
        now = time.time()
        last = bool(stopping)
        busy = False
        for w in watchers:
            w.read(now)
            busy = w.deliver(now, last) or busy
        if last or busy or now - saved_at > 30:
            write_state(args.state, {w.name: w.saved() for w in watchers})
            saved_at = now
        if last:
            return 0
        time.sleep(0.5)


def sample(path, name, logins, limit=2000):
    """Recent lines of a log: how many there are, and the events in them."""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        f.seek(max(0, f.tell() - 1000000))
        lines = f.read().decode("utf-8", "replace").splitlines()[1 if f.tell() > 1000000 else 0 :]
    events = [parse_line(line, logins, name) for line in lines[-limit:] if line.strip()]
    events = [e for e in events if e is not False]
    return len(events), [e for e in events if e]


def check_logs(name, options):
    """Prints what the agent makes of the logs. True if they can be used."""
    good = True
    for path in options["logs"]:
        try:
            total, events = sample(path, name, options["logins"])
        except OSError as err:
            print("  %s: can't be read (%s)" % (path, err.strerror))
            good = False
            continue
        if not total:
            print("  %s: empty so far. That's fine if nobody has visited yet." % path)
            continue
        print("  %s: understood %d of the last %d lines" % (path, len(events), total))
        if len(events) * 2 < total:
            print("    Is this an access log in the usual format? The agent reads the")
            print('    "combined" format of Nginx and Apache, and Caddy\'s JSON.')
            good = good and bool(events)
        hidden = sum(1 for e in events if e["ip"] == "unknown")
        if hidden * 2 > len(events):
            print("    Your log holds Cloudflare's addresses instead of your visitors', so")
            print("    SiteWarden can't tell visitors apart. See Cloudflare's guide")
            print('    "Restoring original visitor IPs", or use the Cloudflare connector instead.')
    return good


def check(args):
    ok = True
    for name, options in load(args.config).items():
        print("%s" % name)
        ok = check_logs(name, options) and ok
        result = Service(options["site"]).check()
        print("  " + explain(result))
        ok = ok and result == "ok"
    return 0 if ok else 1


def status(args):
    state = read_state(args.state)
    code = 0
    for name in load(args.config):
        s = state.get(name)
        if not s:
            print("%s: hasn't started yet" % name)
            code = 1
            continue
        last = s.get("last")
        ago = "%d seconds ago" % (time.time() - last) if last else "never"
        print("%s: %d events reported, last %s" % (name, s.get("sent", 0), ago))
        if s.get("error"):
            print("  " + explain(s["error"]))
            code = 1
    return code


def find_logs(domain):
    """Access logs on this server, the most likely one first."""
    found = []
    for base in LIKELY_LOGS:
        for folder, dirs, files in os.walk(base):
            if folder.count(os.sep) - base.count(os.sep) >= 3:
                dirs[:] = []
            for f in files:
                full = os.path.join(folder, f)
                if re.search(r"access|domlogs", full) and not re.search(r"\.(gz|bz2|xz|\d+)$", f):
                    try:
                        found.append((full, os.stat(full)))
                    except OSError:
                        pass
    name = re.sub(r"^www\.", "", domain.lower())
    found.sort(key=lambda x: (name not in x[0].lower(), -x[1].st_mtime))
    return [path for path, _ in found[:9]]


def ask(question, default=""):
    try:
        answer = input("%s%s: " % (question, " [%s]" % default if default else "")).strip()
    except EOFError:
        answer = ""
    return answer or default


def choose_log(domain):
    logs = find_logs(domain)
    if not logs:
        return ask("Path of the website's access log")
    print("\nWhich access log belongs to %s?" % domain)
    for i, path in enumerate(logs, 1):
        print("  %d. %s" % (i, path))
    answer = ask("Number, or another path", "1")
    if answer.isdigit() and 1 <= int(answer) <= len(logs):
        return logs[int(answer) - 1]
    return answer


UNIT_TEXT = """[Unit]
Description=SiteWarden agent: reports attacks on this server's websites
Documentation=https://github.com/maruftak/sitewarden
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%(python)s %(home)s/agent.py run
Restart=always
RestartSec=10
StateDirectory=sitewarden
UMask=0077

# It may read logs, and nothing else.
DynamicUser=yes
AmbientCapabilities=CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
MemoryMax=200M
CPUQuota=25%%

[Install]
WantedBy=multi-user.target
"""


def systemctl(*args):
    return subprocess.call(["systemctl"] + list(args)) == 0


def write_private(path, text):
    """Only root may read it: it holds the site's secret key."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def install(args):
    if os.geteuid() != 0:
        raise Problem("Installing needs root: sudo python3 %s install" % sys.argv[0])
    domain = args.domain or ask("Your website's address, for example example.com")
    domain = re.sub(r"^https?://|/.*$", "", domain).strip().lower()
    if not re.match(r"^[a-z0-9\u0080-\uffff.-]+(:\d+)?$", domain):
        raise Problem("That isn't a website address.")
    # Not an option on the command line: it would stay in the shell's history.
    code = os.environ.get("SITEWARDEN_CODE") or getpass.getpass(
        "Connection code from its Connect page (nothing shows while you paste): "
    )
    site = read_code(code)
    if not site:
        raise Problem("That isn't a complete connection code. Copy all of it: it starts with sw1.")
    path = args.log or choose_log(domain)
    options = {"site": site, "logs": split(path), "logins": frozenset()}
    print("")
    if not check_logs(domain, options) and not args.force:
        raise Problem("Nothing was changed. Run it again with the right log, or add --force.")

    webroot = args.webroot
    if webroot is None and sys.stdin.isatty():
        webroot = ask("\nFolder with the website's files, to prove it's yours (Enter to skip)")
    if webroot:
        if not os.path.isdir(webroot):
            raise Problem("There is no folder %s. Nothing was changed." % webroot)
        proof = os.path.join(webroot, VERIFY_FILE)
        os.makedirs(os.path.dirname(proof), exist_ok=True)
        with open(proof, "w", encoding="ascii") as f:
            f.write(site["verify_token"] + "\n")
        os.chmod(proof, 0o644)
        print("  Wrote %s, which proves that the website is yours." % proof)
    result = Service(site).check()
    print("  " + explain(result))

    parser = configparser.ConfigParser(interpolation=None)
    parser.read(args.config, encoding="utf-8")
    if not parser.has_section(domain):
        parser.add_section(domain)
    parser.set(domain, "code", re.sub(r"\s+", "", code))
    parser.set(domain, "logs", "\n".join(options["logs"]))
    lines = ["# SiteWarden agent. Private: it holds your websites' secret keys."]
    for section in parser.sections():
        lines += ["", "[%s]" % section]
        for key, value in parser.items(section):
            lines.append("%s = %s" % (key, value.replace("\n", "\n    ")))
        if not parser.has_option(section, "login_paths"):
            lines.append("# Your own login pages, if they aren't called /login or /wp-login.php:")
            lines.append("# login_paths = /members/enter, /account")
    write_private(args.config, "\n".join(lines) + "\n")

    os.makedirs(HOME, exist_ok=True)
    if os.path.realpath(__file__) != os.path.join(HOME, "agent.py"):
        shutil.copyfile(os.path.realpath(__file__), os.path.join(HOME, "agent.py"))
    with open(COMMAND, "w", encoding="ascii") as f:
        f.write('#!/bin/sh\nexec %s %s/agent.py "$@"\n' % (sys.executable, HOME))
    # COMMAND is a shell wrapper the operator runs, so it must be executable.
    os.chmod(COMMAND, 0o755)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    if not os.path.isdir("/run/systemd/system"):
        print("\nThis server doesn't use systemd. Start the agent your own way:\n  %s run" % COMMAND)
        return 0
    with open(UNIT, "w", encoding="ascii") as f:
        f.write(UNIT_TEXT % {"python": sys.executable, "home": HOME})
    if not (
        systemctl("daemon-reload")
        and systemctl("enable", "sitewarden-agent")
        and systemctl("restart", "sitewarden-agent")
    ):
        raise Problem("systemd couldn't start it. See: journalctl -u sitewarden-agent")
    print("\nThe agent is running, and starts by itself with the server.")
    print("Is it working?  sudo sitewarden-agent status")
    if result == "unknown_key":
        print('One step left: press "Check now" on the website\'s Connect page.')
    return 0


def uninstall(args):
    if os.geteuid() != 0:
        raise Problem("Removing it needs root.")
    if os.path.exists(UNIT):
        systemctl("disable", "--now", "sitewarden-agent")
    for path in (UNIT, COMMAND, args.config, os.path.join(HOME, "agent.py"), args.state):
        try:
            os.remove(path)
            print("Removed %s" % path)
        except OSError:
            pass
    for folder in (HOME, os.path.dirname(args.config), os.path.dirname(args.state)):
        try:
            os.rmdir(folder)
        except OSError:
            pass
    if os.path.isdir("/run/systemd/system"):
        systemctl("daemon-reload")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="sitewarden-agent", description="Reports attacks on your websites to SiteWarden."
    )
    parser.add_argument("--version", action="version", version=VERSION)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", default=CONFIG, help="settings file (%s)" % CONFIG)
    common.add_argument("--state", default=STATE, help="where it left off (%s)" % STATE)
    commands = parser.add_subparsers(dest="command", metavar="command")
    commands.required = True
    p = commands.add_parser("install", parents=[common], help="set up a website and keep running")
    p.add_argument("--domain", help="the website's address")
    p.add_argument("--log", help="its access log")
    p.add_argument("--webroot", help="its files, to prove that the website is yours")
    p.add_argument("--force", action="store_true", help="even if the log can't be read yet")
    p.set_defaults(run=install)
    for name, action, text in (
        ("status", status, "is it working?"),
        ("check", check, "try the log and the connection now"),
        ("run", run, "run in the foreground"),
        ("uninstall", uninstall, "remove it"),
    ):
        commands.add_parser(name, parents=[common], help=text).set_defaults(run=action)
    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except Problem as err:
        log(str(err))
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
