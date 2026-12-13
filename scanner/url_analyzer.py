"""URL analysis.

By default the URL is analysed as TEXT ONLY: it is never resolved or
fetched, so the scanner never contacts a suspicious host. Optional online
features (threat-intel APIs, redirect following) are switched on in config.
"""
import ipaddress
import math
import re
from collections import Counter
from typing import List, Tuple
from urllib.parse import urlsplit, parse_qsl, unquote

from .intel import normalise_url
from .scoring import Finding, make, MALICIOUS, SUSPICIOUS

SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country",
                   "kim", "work", "rest", "fit", "loan", "men", "gdn", "cam", "icu", "buzz",
                   "monster", "cyou", "sbs", "lol", "quest", "su"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "rebrand.ly",
              "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "s.id", "t.ly", "v.gd"}
BRANDS = {"paypal", "microsoft", "office365", "outlook", "apple", "icloud", "amazon", "netflix",
          "facebook", "instagram", "google", "gmail", "whatsapp", "dhl", "fedex", "binance",
          "coinbase", "linkedin", "dropbox", "docusign", "adobe", "instapay", "vodafone"}
PHISH_WORDS = {"login", "signin", "sign-in", "verify", "verification", "account", "update", "secure",
               "banking", "confirm", "password", "wallet", "suspended", "unlock", "invoice", "webscr",
               "billing", "recover"}
DOWNLOAD_EXTS = {"exe", "scr", "msi", "bat", "cmd", "ps1", "vbs", "js", "jar", "apk", "hta",
                 "dll", "lnk", "iso", "img", "zip", "rar", "7z", "docm", "xlsm"}
MULTI_PART_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.eg", "edu.eg", "gov.eg", "org.eg",
                       "net.eg", "com.au", "co.jp", "com.br", "co.in", "com.sa", "co.za", "com.tr"}


def registered_domain(host: str) -> str:
    if _ip(host) is not None:
        return host
    labels = host.strip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _ip(host: str):
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


class UrlAnalyzer:
    def __init__(self, offline_intel, online_intel=None, follow_redirects=False, timeout=6.0):
        self.intel = offline_intel
        self.online = online_intel
        self.follow_redirects = follow_redirects
        self.timeout = timeout

    def analyze(self, raw_url: str) -> Tuple[List[Finding], dict]:
        findings: List[Finding] = []
        url = (raw_url or "").strip()
        details = {"submitted": url}
        if not url:
            findings.append(make("url", "Empty URL", 0))
            return findings, details

        lowered = url.lower()
        if lowered.startswith(("javascript:", "data:", "vbscript:")):
            findings.append(make("url-structure", f"Dangerous URL scheme '{lowered.split(':')[0]}:' can run code",
                                 45, force_verdict=SUSPICIOUS))
            details["scheme"] = lowered.split(":")[0]
            return findings, details

        if "://" not in url:
            url = "http://" + url
            details["scheme_assumed"] = True
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            port = parts.port
        except ValueError as exc:
            findings.append(make("url-structure", f"Malformed URL ({exc})", 20))
            return findings, details
        if not host:
            findings.append(make("url-structure", "URL has no host name", 20))
            return findings, details

        reg = registered_domain(host)
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        path = unquote(parts.path or "")
        params = parse_qsl(parts.query, keep_blank_values=True)
        details.update({"normalised": normalise_url(url), "scheme": parts.scheme.lower(), "host": host,
                        "registered_domain": reg, "tld": tld, "port": port, "path": parts.path,
                        "query_params": len(params), "length": len(url)})

        # Threat intelligence first: a hit settles the verdict.
        hit = self.intel.lookup_url(url)
        if hit:
            findings.append(make("url-ioc", f"Listed in offline threat feed ({hit['match']} match): "
                                            f"{hit['threat']} (source: {hit['source']})",
                                 90, force_verdict=MALICIOUS, **hit))
        allowlisted = self.intel.is_allowlisted(reg) and not hit
        if allowlisted:
            findings.append(make("reputation", f"Well-known domain on the allowlist ({reg})", -25))

        findings += self._structure(url, parts, host, port, reg, tld, path, params, allowlisted)

        if self.online:
            f, details["online"] = self._online(url)
            findings += f
        if self.follow_redirects:
            f, details["redirect_chain"] = self._redirects(url)
            findings += f
        else:
            details["redirect_chain"] = None  # not fetched (offline / safe mode)
        return findings, details

    # ------------------------------------------------------------------
    def _structure(self, url, parts, host, port, reg, tld, path, params, allowlisted) -> List[Finding]:
        out = []
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            out.append(make("url-structure", f"Unusual scheme '{scheme}'", 15))
        elif scheme == "http":
            out.append(make("url-structure", "Not encrypted (plain HTTP)", 5))

        ip = _ip(host)
        if ip is not None:
            note = " (private/internal address)" if ip.is_private else ""
            out.append(make("url-structure", f"Uses a raw IP address instead of a domain name{note}", 25))
        elif re.fullmatch(r"(0x[0-9a-f]+|\d{8,10})", host):
            out.append(make("url-structure", "Host is an obfuscated (hex/decimal) IP address", 30))

        if parts.username or "@" in parts.netloc:
            out.append(make("url-structure", "Contains '@' in the address: the text before it hides the real destination", 25))
        if port and port not in (80, 443):
            out.append(make("url-structure", f"Non-standard port {port}", 10))

        if len(url) > 200:
            out.append(make("url-structure", f"Very long URL ({len(url)} characters)", 10))
        elif len(url) > 100:
            out.append(make("url-structure", f"Long URL ({len(url)} characters)", 5))

        if ip is None:
            sub_depth = len(host.split(".")) - len(reg.split("."))
            if sub_depth >= 3:
                out.append(make("url-structure", f"Deep subdomain nesting ({sub_depth} levels)", 10))
            if host.count("-") >= 4:
                out.append(make("url-structure", f"Many hyphens in host name ({host.count('-')})", 5))
            if "xn--" in host:
                out.append(make("url-structure", "Punycode (internationalised) host: possible look-alike/homograph domain", 20))
            elif any(ord(c) > 127 for c in host):
                out.append(make("url-structure", "Non-ASCII characters in host: possible look-alike domain", 20))
            if tld in SUSPICIOUS_TLDS:
                out.append(make("url-structure", f"Top-level domain '.{tld}' is frequently abused", 10))
            label = reg.split(".")[0]
            digits = sum(c.isdigit() for c in label)
            if len(label) >= 6 and digits / len(label) > 0.3:
                out.append(make("url-structure", "Domain name is mostly digits", 5))
            if len(label) >= 12 and _entropy(label) > 3.6:
                out.append(make("url-structure", "Random-looking domain name (possible algorithm-generated domain)", 10))

        if reg in SHORTENERS or host in SHORTENERS:
            out.append(make("url-structure", "URL shortener hides the final destination", 15))

        if not allowlisted:
            text = f"{parts.username or ''} {host} {path}".lower()
            reg_label = reg.split(".")[0]
            brands = sorted(b for b in BRANDS if b in text and reg_label != b)
            if brands:
                out.append(make("phishing", f"Brand name '{brands[0]}' used on an unrelated domain ({reg})", 25))
            words = sorted(w for w in PHISH_WORDS if w in text)
            if len(words) >= 2:
                out.append(make("phishing", f"Several phishing keywords: {', '.join(words[:4])}", 10))
            elif words:
                out.append(make("phishing", f"Phishing keyword: {words[0]}", 5))

        last = path.rsplit("/", 1)[-1]
        if "." in last and last.rsplit(".", 1)[-1].lower() in DOWNLOAD_EXTS:
            out.append(make("url-structure", f"Links directly to a risky file type ('{last}')", 20))
            pieces = last.lower().split(".")
            if len(pieces) >= 3 and pieces[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt", "mp4"}:
                out.append(make("url-structure", f"Double extension in linked file name ('.{pieces[-2]}.{pieces[-1]}')", 15))

        redirect_params = [k for k, v in params if re.match(r"(?i)^(https?:)?//", v)]
        if redirect_params:
            out.append(make("redirect", f"Embedded redirect target in parameter(s): {', '.join(redirect_params[:3])}", 10))
        if "//" in (parts.path or "")[1:]:
            out.append(make("redirect", "Double slash inside the path (redirect trick)", 5))
        pct = url.count("%")
        if "%25" in url.lower():
            out.append(make("url-structure", "Double URL-encoding (obfuscation)", 10))
        elif pct > 10:
            out.append(make("url-structure", f"Heavy percent-encoding ({pct} encoded characters)", 5))
        return out

    def _online(self, url):
        out, info = [], {}
        vt = self.online.virustotal_url(url)
        if vt is not None:
            info["virustotal"] = vt
            if vt.get("known"):
                mal, sus = vt.get("malicious", 0), vt.get("suspicious", 0)
                if mal >= 3:
                    out.append(make("virustotal", f"VirusTotal: {mal} engines flag this URL as malicious", 80,
                                    force_verdict=MALICIOUS))
                elif mal + sus > 0:
                    out.append(make("virustotal", f"VirusTotal: {mal} malicious / {sus} suspicious detections", 30))
                else:
                    out.append(make("virustotal", "VirusTotal: URL known, no detections", -5))
        uh = self.online.urlhaus_url(url)
        if uh is not None:
            info["urlhaus"] = uh
            if uh.get("known"):
                out.append(make("urlhaus", f"URLhaus: listed as {uh.get('threat') or 'malware URL'} "
                                           f"(status: {uh.get('url_status')})", 90, force_verdict=MALICIOUS))
        return out, info

    def _redirects(self, url, max_hops=5):
        """Follow redirects with HEAD requests only (no page content is downloaded)."""
        import requests
        out, chain, current = [], [url], url
        try:
            for _ in range(max_hops):
                r = requests.head(current, allow_redirects=False, timeout=self.timeout)
                loc = r.headers.get("Location")
                if r.status_code not in (301, 302, 303, 307, 308) or not loc:
                    break
                current = requests.compat.urljoin(current, loc)
                chain.append(current)
        except Exception as exc:
            out.append(make("redirect", f"Could not follow redirects: {exc}", 0))
            return out, chain
        if len(chain) > 1:
            first = registered_domain(urlsplit(chain[0]).hostname or "")
            last = registered_domain(urlsplit(chain[-1]).hostname or "")
            out.append(make("redirect", f"{len(chain) - 1} redirect(s) observed", 5 * min(len(chain) - 1, 3)))
            if first != last:
                out.append(make("redirect", f"Redirects to a different domain ({first} -> {last})", 10))
            hit = self.intel.lookup_url(chain[-1])
            if hit:
                out.append(make("url-ioc", f"Final destination is in the threat feed: {hit['threat']}", 90,
                                force_verdict=MALICIOUS))
        return out, chain
