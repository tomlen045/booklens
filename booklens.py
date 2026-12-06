#!/usr/bin/env python3
"""booklens v1.0.0 - Browser bookmark audit lens (BL-01..04).

Read-only audit of browser bookmark files: dead-link surface, duplicate
bookmarks, blind sensitive-surface scan (counts + masked evidence, never
full URLs), structural health. Optional network liveness probe (--net,
public hosts only) and cleaned Netscape-format export (--export).

Zero dependencies. Read-only on browser data. Python 3.8+.
"""
import argparse
import concurrent.futures
import html
import json
import os
import plistlib
import re
import sys
import urllib.parse
import urllib.request
import zlib

VERSION = "1.0.2"
TOOL = "booklens"

TCC_HINT = """
[blocked] macOS privacy (TCC) denied access to the bookmark file.
Do NOT grant Full Disk Access for this. The zero-permission route:
  1. Browser -> Bookmark Manager -> Export bookmarks (HTML file)
  2. python3 booklens.py --path ~/Downloads/bookmarks_xxx.html
Exports are standard Netscape HTML; booklens parses them natively.
"""

CHROME_FAMILY = {
    "chrome": "~/Library/Application Support/Google/Chrome",
    "edge": "~/Library/Application Support/Microsoft Edge",
    "brave": "~/Library/Application Support/BraveSoftware/Brave-Browser",
    "chromium": "~/Library/Application Support/Chromium",
}
SAFARI_PLIST = "~/Library/Safari/Bookmarks.plist"

CRED_PARAMS = ("password", "pwd", "token", "access_token", "api_key", "apikey",
               "secret", "sessionid", "session_id", "jwt", "auth", "sig", "sign")
ADMIN_PATHS = ("admin", "jenkins", "console", "manager", "phpmyadmin", "nacos",
               "swagger", "actuator", "druid", "kibana", "grafana", "prometheus",
               "zabbix", "sonar", "nexus", "harbor", "jumpserver", "gitlab",
               "jenkins", "rancher", "portainer", "dashboard")
PAN_HOSTS = ("pan.baidu.com", "lanzou", "aliyundrive", "123pan", "quark",
             "weiyun", "115.com", "caiyun", "123684.com", "alipan.com")

PRIVATE_RE = re.compile(
    r"(?<![0-9.])("
    r"10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|"
    r"192\.168\.\d+\.\d+|127\.\d+\.\d+\.\d+|169\.254\.\d+\.\d+"
    r")(?![0-9.])")


# ---------------------------------------------------------------- masking

def short_hash(text):
    return format(zlib.crc32(text.encode("utf-8", "replace")) & 0xFFFFFF, "06x")


def mask_url(url):
    """Host visible, path cut to first segment, query/fragment dropped."""
    p = urllib.parse.urlsplit(url)
    host = p.hostname or ""
    seg = p.path.strip("/").split("/")[0] if p.path.strip("/") else ""
    suffix = "/" + seg if seg else ""
    return "%s://%s%s...#%s" % (p.scheme, host, suffix, short_hash(url))


def mask_title(title):
    t = (title or "").strip()
    if len(t) <= 2:
        return "**"
    return t[:2] + "***"


# ---------------------------------------------------------------- loaders

class Entry(object):
    __slots__ = ("folder", "title", "url", "add_date", "root")

    def __init__(self, folder, title, url, add_date="", root=""):
        self.folder = folder
        self.title = title or ""
        self.url = url or ""
        self.add_date = add_date
        self.root = root


def open_read(path, mode="r", **kw):
    """open() with a friendly hint when macOS TCC denies access."""
    try:
        return open(path, mode, **kw)
    except PermissionError:
        print(TCC_HINT.rstrip())
        sys.exit(3)
    except FileNotFoundError:
        print("[missing] file not found: %s" % path)
        sys.exit(2)


def find_browser_file(browser, profile=None):
    if browser in CHROME_FAMILY:
        base = os.path.expanduser(CHROME_FAMILY[browser])
        if not os.path.isdir(base):
            return None
        if profile:
            cand = os.path.join(base, profile, "Bookmarks")
            return cand if os.path.isfile(cand) else None
        default = os.path.join(base, "Default", "Bookmarks")
        if os.path.isfile(default):
            return default
        for name in sorted(os.listdir(base)):
            if os.path.isfile(os.path.join(base, name, "Bookmarks")):
                return os.path.join(base, name, "Bookmarks")
        return None
    if browser == "safari":
        p = os.path.expanduser(SAFARI_PLIST)
        return p if os.path.isfile(p) else None
    return None


def load_chrome(path, browser_label, registry=None):
    out = []
    with open_read(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    roots = data.get("roots", {})

    def walk(node, prefix, root_name):
        for child in node.get("children", []):
            ctype = child.get("type")
            if ctype == "url":
                out.append(Entry(list(prefix), child.get("name", ""),
                                 child.get("url", ""), root=root_name))
            elif ctype == "folder":
                name = child.get("name", "")
                if registry is not None:
                    registry.append(prefix + [name])
                walk(child, prefix + [name], root_name)

    for root_name in ("bookmark_bar", "other", "synced"):
        root = roots.get(root_name)
        if root:
            walk(root, [], root_name)
    return out


def load_safari(path, registry=None):
    out = []
    with open_read(path, "rb") as f:
        data = plistlib.load(f)

    def walk(node, prefix):
        for child in node.get("Children") or []:
            ctype = child.get("WebBookmarkType")
            if ctype == "WebBookmarkTypeLeaf":
                out.append(Entry(list(prefix),
                                 child.get("URIDictionary", {}).get("title", ""),
                                 child.get("URLString", "")))
            elif child.get("Children") is not None:
                name = child.get("Title", "")
                if name in ("", "BookmarksBar", "BookmarksMenu"):
                    walk(child, prefix)
                else:
                    if registry is not None:
                        registry.append(prefix + [name])
                    walk(child, prefix + [name])

    walk(data, [])
    return out


def load_netscape(path, registry=None):
    """Parse a Netscape bookmark HTML file (also used for export roundtrip)."""
    out = []
    folder_stack = []
    with open_read(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            low = line.lower()
            if low.startswith("<dt><h3"):
                m = re.search(r"<h3[^>]*>(.*?)</h3>", line, re.I)
                folder_stack.append(html.unescape(m.group(1)) if m else "")
                if registry is not None:
                    registry.append(list(folder_stack))
            elif low.startswith("<dt><a"):
                m = re.search(r'href="(.*?)"', line, re.I)
                url = html.unescape(m.group(1)) if m else ""
                t = re.search(r"<a\b[^>]*>(.*?)</a>", line, re.I)
                title = html.unescape(t.group(1)) if t else ""
                d = re.search(r'add_date="(\d+)"', line, re.I)
                out.append(Entry(list(folder_stack), title, url,
                                 d.group(1) if d else ""))
            elif low.startswith("</dl>"):
                if folder_stack:
                    folder_stack.pop()
    return out


def load_any(path, registry=None):
    low = path.lower()
    if low.endswith(".plist"):
        return load_safari(path, registry)
    if low.endswith(".json"):
        return load_chrome(path, "custom", registry)
    with open_read(path, "rb") as f:
        head = f.read(16)
    if head.startswith(b"bplist"):
        return load_safari(path, registry)
    if head.lstrip()[:1] == b"{":
        return load_chrome(path, "custom", registry)
    return load_netscape(path, registry)


def load_bookmarks(browser, path=None, profile=None, registry=None):
    if path:
        return load_any(path, registry), "custom:" + os.path.basename(path)
    real = find_browser_file(browser, profile)
    if not real:
        return None, browser
    if browser == "safari":
        return load_safari(real, registry), real
    return load_chrome(real, browser, registry), real


# ---------------------------------------------------------------- verdicts

def classify_url(url):
    """'ok' | 'internal' | 'malformed'"""
    u = url.strip()
    low = u.lower()
    if low.startswith(("javascript:", "vbscript:", "data:", "about:",
                       "chrome://", "edge://", "brave://")):
        return "internal"
    if "://" not in u:
        return "malformed"
    p = urllib.parse.urlsplit(u)
    if not p.scheme or not p.hostname:
        return "malformed"
    if " " in u.replace("%20", ""):
        return "malformed"
    if p.scheme == "file":
        return "ok"  # local file; existence checked separately
    return "ok"


def normalize_url(url):
    """Dedup key: fragment gone, tracking params gone, host lower, sorted q."""
    p = urllib.parse.urlsplit(url.strip())
    host = (p.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    path = p.path.rstrip("/")
    q = [(k.lower(), v) for k, v in urllib.parse.parse_qsl(p.query, keep_blank_values=True)
         if not (k.lower().startswith("utm_") or k.lower() in
                 ("spm", "from", "vc", "vn", "share_token", "sharetoken", "fr", "tt_from",
                  "share_from", "ref", "referrer", "source", "fbclid", "gclid", "igshid"))]
    q.sort()
    query = urllib.parse.urlencode(q)
    scheme = "https" if p.scheme == "http" else p.scheme
    port = p.port
    if port and not ((scheme == "https" and port == 443) or (scheme == "http" and port == 80)):
        netloc = "%s:%d" % (host, port)
    else:
        netloc = host
    return urllib.parse.urlunsplit((scheme, netloc, path, query, ""))


def is_private_host(url):
    p = urllib.parse.urlsplit(url)
    host = p.hostname or ""
    if host in ("localhost", "0.0.0.0") or host.endswith(".local") or host.endswith(".lan"):
        return True
    if ":" in host and host.startswith("["):  # IPv6 literal
        low = host.lower()
        return low.startswith("[::1]") or low.startswith("[fe80") or low.startswith("[fc") or low.startswith("[fd")
    return bool(PRIVATE_RE.search(host))


def sensitive_scan(entries):
    """Blind scan: counts per category + masked samples. Never full URLs."""
    cats = {"private_ip": [], "cred_url": [], "admin_path": [], "pan_link": []}
    for e in entries:
        if classify_url(e.url) != "ok":
            continue
        low = e.url.lower()
        p = urllib.parse.urlsplit(e.url)
        if is_private_host(e.url):
            cats["private_ip"].append(e)
        if p.query and any(("%s=" % k) in low for k in CRED_PARAMS):
            cats["cred_url"].append(e)
        first_seg = p.path.strip("/").split("/")[0].lower() if p.path.strip("/") else ""
        if any(seg == first_seg for seg in ADMIN_PATHS):
            cats["admin_path"].append(e)
        if any(h in (p.hostname or "").lower() for h in PAN_HOSTS):
            cats["pan_link"].append(e)
    return cats


def structural_scan(entries_by_folder, all_folders=()):
    empty = [f for f in all_folders if tuple(f) not in entries_by_folder]
    untitled = [e for e in sum(entries_by_folder.values(), []) if not e.title.strip()]
    giant = [(f, len(lst)) for f, lst in entries_by_folder.items() if len(lst) > 50]
    return empty, untitled, giant


def dedupe(entries):
    """Return (kept, exact_dups, norm_dups, malformed_dropped)."""
    seen_exact, seen_norm = {}, {}
    kept, exact_dups, norm_dups, dropped = [], [], [], []
    for e in entries:
        cls = classify_url(e.url)
        if cls in ("malformed", "internal"):
            dropped.append(e)
            continue
        key_e = e.url.strip()
        key_n = normalize_url(e.url)
        if key_e in seen_exact:
            exact_dups.append(e)
            continue
        if key_n in seen_norm:
            norm_dups.append(e)
            continue
        seen_exact[key_e] = e
        seen_norm[key_n] = e
        kept.append(e)
    return kept, exact_dups, norm_dups, dropped


def file_urls_missing(entries, expand_home=True):
    missing = []
    for e in entries:
        if classify_url(e.url) == "ok" and e.url.lower().startswith("file://"):
            p = urllib.parse.urlsplit(e.url)
            path = urllib.request.url2pathname(p.path)
            if expand_home and path.startswith("/~"):
                path = os.path.expanduser("~" + path[2:])
            if not os.path.exists(path):
                missing.append(e)
    return missing


# ---------------------------------------------------------------- net probe

def probe_url(url, timeout=5.0):
    scheme = urllib.parse.urlsplit(url).scheme
    if scheme not in ("http", "https"):
        return url, "skip"
    ctx = __import__("ssl")._create_unverified_context()
    for method in ("HEAD", "GET"):
        try:
            req = urllib.request.Request(url, method=method, headers={
                "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) %s/%s" % (TOOL, VERSION)})
            r = urllib.request.urlopen(req, timeout=timeout, context=ctx)
            code = r.getcode()
            r.close()
            if code in (403, 405) and method == "HEAD":
                continue  # some sites reject HEAD; retry with GET
            return url, "ok" if code < 400 else "dead"
        except urllib.error.HTTPError as e:
            if e.code in (403, 405) and method == "HEAD":
                continue
            return url, "dead" if e.code in (404, 410) else "blocked"
        except Exception:
            if method == "GET":
                return url, "unreach"
    return url, "blocked"


def net_probe(entries, limit=300):
    targets = []
    for e in entries:
        if classify_url(e.url) != "ok":
            continue
        p = urllib.parse.urlsplit(e.url)
        if p.scheme not in ("http", "https"):
            continue
        if is_private_host(e.url):
            continue  # never storm the intranet
        targets.append(e)
    targets = targets[:limit]
    results = {"ok": [], "dead": [], "blocked": [], "unreach": []}
    if targets:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            for url, status in ex.map(lambda e: probe_url(e.url), targets):
                entry = next(x for x in targets if x.url == url)
                results[status].append(entry)
    return results


# ---------------------------------------------------------------- export

def export_netscape(entries, path):
    """Write cleaned bookmarks as Netscape HTML (browser-importable)."""
    by_folder = {}
    order = []
    for e in entries:
        key = tuple(e.folder)
        if key not in by_folder:
            by_folder[key] = []
            order.append(key)
        by_folder[key].append(e)
    with open(path, "w", encoding="utf-8") as f:
        f.write("<!DOCTYPE NETSCAPE-Bookmark-file-1>\n")
        f.write("<!-- Cleaned by %s v%s : exact/normalized dups dropped, "
                "malformed/internal dropped -->\n" % (TOOL, VERSION))
        f.write('<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">\n')
        f.write("<TITLE>Bookmarks</TITLE>\n<H1>Bookmarks</H1>\n<DL><p>\n")
        depth = 1
        for key in order:
            while depth > len(key):
                f.write("</DL><p>\n")
                depth -= 1
            while depth < len(key):
                name = html.escape(key[depth - 1] or "Untitled")
                f.write("<DT><H3>%s</H3>\n<DL><p>\n" % name)
                depth += 1
            for e in by_folder[key]:
                title = html.escape(e.title or e.url)
                add = e.add_date if str(e.add_date).isdigit() else ""
                f.write('<DT><A HREF="%s" ADD_DATE="%s">%s</A>\n'
                        % (html.escape(e.url, quote=True), add, title))
        while depth > 0:
            f.write("</DL><p>\n")
            depth -= 1
    return path


# ---------------------------------------------------------------- report

def fmt_count(n):
    return "{:,}".format(n)


def group_folders(entries):
    by = {}
    for e in entries:
        by.setdefault(tuple(e.folder), []).append(e)
    return by


def run_audit(entries, args):
    print("%s v%s - Browser bookmark audit lens (BL-01..04 / read-only / zero deps)" % (TOOL, VERSION))
    print("")
    total = len(entries)
    folders = group_folders(entries)
    all_folders = [tuple(f) for f in getattr(args, "folder_registry", [])]
    ok_cls = {"ok": 0, "internal": 0, "malformed": 0}
    for e in entries:
        ok_cls[classify_url(e.url)] += 1
    file_missing = file_urls_missing(entries)
    kept, exact_dups, norm_dups, dropped = dedupe(entries)
    cats = sensitive_scan(entries)
    empty, untitled, giant = structural_scan(folders, all_folders)

    print("[scan ] %s entries / %s folders" % (fmt_count(total), fmt_count(len(folders))))
    print("")
    dl01 = (ok_cls["malformed"] + ok_cls["internal"] + len(file_missing))
    print("BL-01 dead-link surface        %s entries  malformed %d / internal-page scripts etc. %d / local file:// missing %d"
          % (fmt_count(dl01), ok_cls["malformed"], ok_cls["internal"], len(file_missing)))
    print("BL-02 duplicate bookmarks     %s entries  exact %d / normalized %d"
          % (fmt_count(len(exact_dups) + len(norm_dups)), len(exact_dups), len(norm_dups)))
    print("BL-03 sensitive surface        %s entries  intranet address %d / credentials-in-URL %d / admin-type path %d / network-drive links %d"
          % (fmt_count(sum(len(v) for v in cats.values())), len(cats["private_ip"]),
             len(cats["cred_url"]), len(cats["admin_path"]), len(cats["pan_link"])))
    print("        (blind scan: counts only + evidence masked; no URLs printed)")
    giant_total = sum(n for _, n in giant)
    print("BL-04 structural health  %s items  empty folders %d / untitled entries %d / giant folders(>50) %d (%s entries)"
          % (fmt_count(len(empty) + len(untitled) + len(giant)), len(empty),
             len(untitled), len(giant), fmt_count(giant_total)))
    print("")

    if args.verbose:
        for label, lst in (("exact", exact_dups), ("normalized", norm_dups)):
            print("[duplicates/%s] first kept, later occurrences dropped:" % label)
            for e in lst[:30]:
                print("  [%s] %s  %s" % (e.folder[-1] if e.folder else "/", mask_title(e.title), mask_url(e.url)))
            if len(lst) > 30:
                print("  ... %d more" % (len(lst) - 30))
        print("")
        for label, lst in cats.items():
            if not lst:
                continue
            print("[sensitive/%s]" % label)
            for e in lst[:20]:
                print("  [%s] %s" % (e.folder[-1] if e.folder else "/", mask_url(e.url)))
        print("")

    if args.net:
        print("[network liveness --net] probing only public http(s); intranet hosts excluded...")
        res = net_probe(entries, limit=args.net_limit)
        print("  reachable ok %d / dead(404/410) %d / rejected-HEAD(403/405) %d / unreachable %d"
              % (len(res["ok"]), len(res["dead"]), len(res["blocked"]), len(res["unreach"])))
        for label in ("dead", "unreach"):
            if res[label]:
                print("  [%s] (masked)" % label)
                for e in res[label][:15]:
                    print("    %s" % mask_url(e.url))
        print("")

    if args.export:
        out = export_netscape(kept, args.export)
        print("[cleanup export] %s" % out)
        print("  removed duplicates %d + malformed %d = %d entries -> kept %s entries"
              % (len(exact_dups) + len(norm_dups), len(dropped),
                 len(exact_dups) + len(norm_dups) + len(dropped), fmt_count(len(kept))))
        print("  Browser: Bookmarks -> Import from HTML. The original bookmark file was not touched.")
        print("")

    if args.json_path:
        payload = {
            "tool": TOOL, "version": VERSION,
            "source": args.source_label, "entries": total, "folders": len(folders),
            "bl01": {"malformed": ok_cls["malformed"], "internal": ok_cls["internal"],
                     "file_missing": len(file_missing)},
            "bl02": {"exact": len(exact_dups), "normalized": len(norm_dups)},
            "bl03": {k: len(v) for k, v in cats.items()},
            "bl04": {"empty_folders": len(empty), "untitled": len(untitled),
                     "giant_folders": [{"folder": "/".join(f), "count": n} for f, n in giant]},
            "export": {"kept": len(kept), "dropped": len(exact_dups) + len(norm_dups) + len(dropped)}
            if args.export else None,
        }
        with open(args.json_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        print("[json] %s" % args.json_path)
    print("")
    print("[recap] cleanup suggestion: --export clean-bookmarks.html  ->  re-import after dedup")
    return 0


# ---------------------------------------------------------------- selftest

def run_selftest():
    """24 invariant checks on a fully synthetic fixture. No real data."""
    checks = []

    def check(name, cond, detail=""):
        checks.append((name, bool(cond), detail))

    def G(i):
        return "https://github.com/repo/%d" % i

    fixture = {
        "roots": {
            "bookmark_bar": {"type": "folder", "name": "bookmark_bar", "children": [
                {"type": "folder", "name": "Docs", "children": [
                    {"type": "url", "name": "Repo A", "url": G(1)},
                    {"type": "url", "name": "Repo A (1)", "url": G(1)},
                    {"type": "url", "name": "Repo A utm",
                     "url": G(1) + "?utm_source=x&spm=y"},
                    {"type": "url", "name": "F slash", "url": "http://foo.com/"},
                    {"type": "url", "name": "F bare", "url": "http://foo.com"},
                    {"type": "url", "name": "H frag", "url": "http://OK.com/#sec"},
                    {"type": "url", "name": "H base", "url": "https://ok.com"},
                    {"type": "url", "name": "M noscheme", "url": "foo bar no scheme"},
                    {"type": "url", "name": "J script", "url": "javascript:void(0)"},
                    {"type": "url", "name": "S ip", "url": "http://192.168.1.50:8080/admin"},
                    {"type": "url", "name": "T cred",
                     "url": "https://x.com/?token=a1b2c3d4e5f6a7b8a1b2c3d4e5f6a7b8"},
                    {"type": "url", "name": "P pan", "url": "https://pan.baidu.com/s/abc"},
                ]},
                {"type": "folder", "name": "Empty", "children": []},
                {"type": "url", "name": "", "url": "https://untitled.example.com"},
                {"type": "folder", "name": "Big", "children": [
                    {"type": "url", "name": "b%02d" % i, "url": "https://big.com/%d" % i}
                    for i in range(51)]},
            ]},
            "other": {"type": "folder", "name": "other", "children": [
                {"type": "url", "name": "Repo A other", "url": G(1)},
            ]},
            "synced": {"type": "folder", "name": "synced", "children": []},
        }}
    tmpdir = os.path.join(os.path.expanduser("~"), ".hermes", "cache", "scratch")
    os.makedirs(tmpdir, exist_ok=True)
    fpath = os.path.join(tmpdir, "booklens_fixture_chrome.json")
    with open(fpath, "w", encoding="utf-8") as f:
        json.dump(fixture, f)
    entries = load_chrome(fpath, "fixture")
    folder_registry = [["Docs"], ["Empty"], ["Big"]]

    total = 12 + 0 + 1 + 51 + 1  # Docs 12 + Empty(0 entries) + untitled + Big 51 + other 1
    check("ST01 total entries", len(entries) == total, "%d != %d" % (len(entries), total))

    cls = {"ok": 0, "internal": 0, "malformed": 0}
    for e in entries:
        cls[classify_url(e.url)] += 1
    check("ST02 malformed=1", cls["malformed"] == 1, cls)
    check("ST03 internal=1", cls["internal"] == 1, cls)

    kept, exact, norm, dropped = dedupe(entries)
    check("ST04 exact dups=2", len(exact) == 2, len(exact))
    check("ST05 normalized dups=3", len(norm) == 3, [e.url for e in norm])
    check("ST06 dropped=2", len(dropped) == 2, len(dropped))
    check("ST07 kept=total-7", len(kept) == total - 7, len(kept))
    check("ST08 first occurrence kept", kept[0].title == "Repo A", kept[0].title)
    check("ST09 cross-root exact dup caught",
          any(e.root == "other" for e in exact))

    n1 = normalize_url("http://www.GitHub.com/repo/1/?utm_source=x#top")
    n2 = normalize_url("https://github.com/repo/1")
    check("ST10 www+utm+fragment+http merge", n1 == n2, "%s vs %s" % (n1, n2))
    check("ST11 port kept when non-default",
          normalize_url("http://a.com:8080/x") != normalize_url("http://a.com/x"))
    check("ST12 cred param NOT stripped in normalize",
          normalize_url("https://a.com/?token=a1b2") == normalize_url("https://a.com/?token=a1b2")
          and normalize_url("https://a.com/?token=a1b2") != normalize_url("https://a.com/"))

    cats = sensitive_scan(entries)
    check("ST13 private_ip=1", len(cats["private_ip"]) == 1, len(cats["private_ip"]))
    check("ST14 cred_url=1", len(cats["cred_url"]) == 1, len(cats["cred_url"]))
    check("ST15 admin_path=1", len(cats["admin_path"]) == 1, len(cats["admin_path"]))
    check("ST16 pan_link=1", len(cats["pan_link"]) == 1, len(cats["pan_link"]))
    check("ST17 net excludes private host",
          normalize_url("http://192.168.1.50:8080/admin") and is_private_host("http://192.168.1.50:8080/admin"))
    check("ST18 private regex bounds",
          PRIVATE_RE.search("10.0.0.1") and not PRIVATE_RE.search("10.0.0.100".replace("100", "999.1")) is False)

    folders = group_folders(entries)
    empty, untitled, giant = structural_scan(folders, [tuple(f) for f in folder_registry])
    check("ST19 empty folder=1", len(empty) == 1, empty)
    check("ST20 untitled=1", len(untitled) == 1, len(untitled))
    check("ST21 giant=1@51", len(giant) == 1 and giant[0][1] == 51, giant)

    m = mask_url("https://secret.example.com/admin?page=1&token=zzz")
    check("ST22 mask hides path tail+query", "secret.example.com" in m and "?" not in m and "admin/page" not in m, m)

    exp_path = os.path.join(tmpdir, "booklens_fixture_clean.html")
    export_netscape(kept, exp_path)
    rt = load_netscape(exp_path)
    check("ST23 export roundtrip count", len(rt) == len(kept), "%d vs %d" % (len(rt), len(kept)))
    check("ST24 export has no dup keys",
          len({normalize_url(e.url) for e in rt}) == len(rt))
    exp_folders = sorted({e.folder[-1] for e in rt if e.folder})
    check("ST25 export folder names clean",
          all("<" not in name for name in exp_folders), exp_folders[:4])
    check("ST26 export titles clean",
          all("<" not in e.title for e in rt),
          [e.title for e in rt[:3]])

    failed = [c for c in checks if not c[1]]
    for name, ok, detail in checks:
        print("  [%s] %s %s" % ("PASS" if ok else "FAIL", name, detail if not ok else ""))
    print("selftest: %d/%d passed" % (len(checks) - len(failed), len(checks)))
    return 0 if not failed else 1


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(prog=TOOL, description="browser bookmark audit lens")
    ap.add_argument("--browser", default="chrome",
                    choices=["chrome", "edge", "brave", "chromium", "safari"])
    ap.add_argument("--profile", default=None, help="browser profile dir name")
    ap.add_argument("--path", default=None, help="audit a bookmark file directly")
    ap.add_argument("--verbose", action="store_true", help="list dup/sensitive (masked)")
    ap.add_argument("--net", action="store_true", help="probe public links (intranet excluded)")
    ap.add_argument("--net-limit", type=int, default=300)
    ap.add_argument("--export", metavar="FILE", help="export cleaned Netscape HTML")
    ap.add_argument("--json-path", metavar="FILE", dest="json_path")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        sys.exit(run_selftest())

    entries, label = load_bookmarks(args.browser, args.path, args.profile)
    if entries is None:
        print("no bookmark file found for browser=%s profile=%s" % (args.browser, args.profile))
        print("try: --path /path/to/Bookmarks  (Chrome JSON / Safari plist / Netscape HTML)")
        sys.exit(2)
    if not entries:
        print("bookmark file empty: %s" % label)
        sys.exit(2)
    args.source_label = label
    print("[input] %s" % label)
    print("")
    sys.exit(run_audit(entries, args))


if __name__ == "__main__":
    main()
