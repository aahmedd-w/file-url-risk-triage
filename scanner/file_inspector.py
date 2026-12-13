"""Static file inspection. Nothing here executes, imports or opens the file in
another program: it only reads bytes.

Checks
  1. True file type from magic bytes, and extension spoofing
  2. Filename tricks (double extension, right-to-left override)
  3. Hashes (MD5, SHA-1, SHA-256) and offline hash IOC lookup
  4. Windows PE header: digital-signature presence/validity, packer sections
  5. Static string indicators (APIs, script and ransomware patterns, PDF actions)
  6. Archive / Office container contents (macros, hidden executables)
  7. Entropy (packed or encrypted content)
  8. YARA rules
  9. Optional online hash lookups (VirusTotal / URLhaus)
"""
import hashlib
import io
import math
import re
import struct
import zipfile
from collections import Counter
from pathlib import PurePath
from typing import List, Optional, Tuple

from .scoring import Finding, make, MALICIOUS, SUSPICIOUS

MAX_SCAN_BYTES = 20 * 1024 * 1024   # string/regex scanning limit
MAX_INNER_READ = 5 * 1024 * 1024    # largest archive member we will read

# Split so this source file is not itself flagged by antivirus.
_EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-" + b"ANTIVIRUS-TEST-FILE!$H+H*"

EXECUTABLE_EXTS = {
    "exe", "dll", "scr", "com", "pif", "cpl", "msi", "sys", "ocx", "bat", "cmd",
    "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "jar", "apk",
    "lnk", "sh", "elf", "bin", "app", "dylib", "so",
}
EXECUTABLE_TYPES = {"pe", "elf", "macho", "jar", "apk", "hta",
                    "script-powershell", "script-vbs", "script-batch", "script-shell"}
COMPRESSED_TYPES = {"zip", "docx", "xlsx", "pptx", "jar", "apk", "odf", "png", "jpeg",
                    "gif", "gzip", "7z", "rar", "pdf"}
TEXT_EXTS = {"txt", "csv", "json", "xml", "log", "md", "ini", "cfg", "conf", "yml", "yaml",
             "html", "htm", "css", "py", "c", "h", "java", "sql", "tsv", "rtf", ""}

# (type id, magic, offset, description, extensions that legitimately carry it)
MAGIC = [
    ("ole", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "OLE2 compound file (legacy Office / MSI)",
     {"doc", "xls", "ppt", "msi", "msg", "dot", "xlt", "pps"}),
    ("png", b"\x89PNG\r\n\x1a\n", 0, "PNG image", {"png"}),
    ("7z", b"7z\xbc\xaf\x27\x1c", 0, "7-Zip archive", {"7z"}),
    ("rar", b"Rar!\x1a\x07", 0, "RAR archive", {"rar"}),
    ("elf", b"\x7fELF", 0, "ELF executable (Linux)", {"elf", "so", "bin", "o", ""}),
    ("pdf", b"%PDF-", 0, "PDF document", {"pdf"}),
    ("zip", b"PK\x03\x04", 0, "ZIP archive", {"zip"}),
    ("zip", b"PK\x05\x06", 0, "ZIP archive (empty)", {"zip"}),
    ("gif", b"GIF87a", 0, "GIF image", {"gif"}),
    ("gif", b"GIF89a", 0, "GIF image", {"gif"}),
    ("rtf", b"{\\rtf", 0, "Rich Text Format document", {"rtf", "doc"}),
    ("jpeg", b"\xff\xd8\xff", 0, "JPEG image", {"jpg", "jpeg", "jpe", "jfif"}),
    ("gzip", b"\x1f\x8b", 0, "GZIP archive", {"gz", "tgz"}),
    ("macho", b"\xcf\xfa\xed\xfe", 0, "Mach-O executable (macOS)", {"", "dylib", "app", "bin"}),
    ("macho", b"\xfe\xed\xfa\xcf", 0, "Mach-O executable (macOS)", {"", "dylib", "app", "bin"}),
    ("pe", b"MZ", 0, "Windows executable (MZ/PE)",
     {"exe", "dll", "sys", "scr", "com", "cpl", "ocx", "drv", "efi", "mui"}),
]

# (regex on lower-cased bytes, points, reason, only-for-types or None)
STRING_INDICATORS = [
    (rb"createremotethread", 15, "Process-injection API: CreateRemoteThread", None),
    (rb"writeprocessmemory", 10, "Process-injection API: WriteProcessMemory", None),
    (rb"virtualallocex", 10, "Process-injection API: VirtualAllocEx", None),
    (rb"setwindowshookex", 10, "Input-hooking API: SetWindowsHookEx (keylogger technique)", None),
    (rb"getasynckeystate", 10, "Keystroke-capture API: GetAsyncKeyState", None),
    (rb"isdebuggerpresent", 5, "Anti-debugging check: IsDebuggerPresent", None),
    (rb"urldownloadtofile", 15, "Downloads files from the internet (URLDownloadToFile)", None),
    (rb"powershell(\.exe)?[^\n]{0,60}\s-(e|ec|enc|encodedcommand)\s", 25, "Encoded PowerShell command", None),
    (rb"invoke-expression|\biex\s*[\(\$]", 15, "PowerShell Invoke-Expression (runs code built from strings)", None),
    (rb"net\.webclient|downloadstring\s*\(|downloadfile\s*\(|invoke-webrequest", 15,
     "Script downloads content from the internet", None),
    (rb"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete", 35,
     "Deletes Volume Shadow Copies (ransomware behaviour)", None),
    (rb"bcdedit[^\n]{0,40}recoveryenabled\s+no", 25, "Disables Windows recovery (ransomware behaviour)", None),
    (rb"your files (have been|are) encrypted|decrypt your files|send \S* ?bitcoin", 25, "Ransom-note wording", None),
    (rb"mimikatz|sekurlsa::", 40, "Credential-theft tool strings (Mimikatz)", None),
    (rb"wscript\.shell", 10, "Uses WScript.Shell to run commands", None),
    (rb"\b(auto_?open|document_open|workbook_open|autoexec)\b", 20, "Office macro that runs automatically on open", None),
    (rb"cmd(\.exe)?\s+/[ck]\s", 10, "Runs shell commands (cmd /c)", None),
    (rb"schtasks(\.exe)?\s+/create", 15, "Creates a scheduled task (persistence)", None),
    (rb"currentversion\\run", 15, "References the Run registry key (persistence)", None),
    (rb"/javascript|/js\s*[\(<]", 15, "PDF contains JavaScript", {"pdf"}),
    (rb"/openaction|/aa\s*<<", 10, "PDF performs an action automatically when opened", {"pdf"}),
    (rb"/launch", 25, "PDF can launch an external program", {"pdf"}),
    (rb"/embeddedfile", 10, "PDF contains an embedded file", {"pdf"}),
]
STRING_POINTS_CAP = 60
URL_RE = re.compile(rb"https?://[\x21-\x7e]{4,200}")
B64_RE = re.compile(rb"[A-Za-z0-9+/]{200,}={0,2}")


# ---------------------------------------------------------------- helpers
def compute_hashes(data: bytes) -> dict:
    return {"md5": hashlib.md5(data).hexdigest(),
            "sha1": hashlib.sha1(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest()}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return round(-sum(c / n * math.log2(c / n) for c in Counter(data).values()), 3)


def extension_of(filename: str) -> str:
    return PurePath(filename).suffix.lower().lstrip(".")


def _is_text(data: bytes) -> bool:
    sample = data[:8192]
    if not sample or b"\x00" in sample:
        return False
    text = sample.decode("utf-8", errors="ignore")
    if not text:
        return False
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    return printable / len(text) > 0.95


def _classify_text(data: bytes) -> Tuple[str, str, set]:
    t = data[:65536].lower()
    if t.startswith(b"#!"):
        return "script-shell", "Shell script", {"sh", "bash", "py", "pl", "rb", ""}
    if b"<hta:application" in t:
        return "hta", "HTML Application (HTA)", {"hta"}
    if re.search(rb"invoke-expression|-encodedcommand|new-object\s|\$env:|write-host|param\s*\(", t):
        return "script-powershell", "PowerShell script", {"ps1", "psm1", "psd1"}
    if re.search(rb"createobject\s*\(|wscript\.", t):
        return "script-vbs", "VBScript / Windows Script", {"vbs", "vbe", "wsf", "js", "jse"}
    if re.search(rb"^\s*@echo off", t, re.M) or re.search(rb"^\s*(goto|call)\s+:\w", t, re.M):
        return "script-batch", "Windows batch script", {"bat", "cmd"}
    if re.search(rb"<!doctype html|<html", t):
        return "html", "HTML document", {"html", "htm", "xhtml"}
    return "text", "Plain text", TEXT_EXTS


def _refine_zip(data: bytes):
    """Identify ZIP-based formats by their member names (no decompression)."""
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        infos = z.infolist()
    except Exception:
        return ("zip", "ZIP archive (unreadable / corrupt)", {"zip"}), None, []
    names = [i.filename for i in infos]
    if "[Content_Types].xml" in names:
        if any(n.startswith("word/") for n in names):
            t = ("docx", "Word document (OOXML)", {"docx", "docm", "dotx", "dotm"})
        elif any(n.startswith("xl/") for n in names):
            t = ("xlsx", "Excel workbook (OOXML)", {"xlsx", "xlsm", "xltx", "xltm"})
        elif any(n.startswith("ppt/") for n in names):
            t = ("pptx", "PowerPoint presentation (OOXML)", {"pptx", "pptm", "ppsx", "potx"})
        else:
            t = ("zip", "OOXML container", {"zip"})
    elif "AndroidManifest.xml" in names:
        t = ("apk", "Android application package (APK)", {"apk"})
    elif "META-INF/MANIFEST.MF" in names:
        t = ("jar", "Java archive (JAR)", {"jar", "war", "ear"})
    elif "mimetype" in names:
        t = ("odf", "OpenDocument file", {"odt", "ods", "odp", "odg"})
    else:
        t = ("zip", "ZIP archive", {"zip"})
    return t, z, infos


def detect_type(data: bytes) -> dict:
    for type_id, magic, off, desc, exts in MAGIC:
        if data[off:off + len(magic)] == magic:
            if type_id == "zip":
                (type_id, desc, exts), _, _ = _refine_zip(data)
            return {"id": type_id, "description": desc, "expected_exts": sorted(exts), "magic_hex": magic.hex()}
    if _is_text(data):
        type_id, desc, exts = _classify_text(data)
        return {"id": type_id, "description": desc, "expected_exts": sorted(exts), "magic_hex": None}
    return {"id": "unknown", "description": "Unknown binary data", "expected_exts": [], "magic_hex": data[:8].hex()}


def parse_pe(data: bytes) -> Optional[dict]:
    """Minimal PE header parser (no third-party dependency)."""
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return {"valid": False}
        machine, nsec, timestamp, _, _, opt_size, chars = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
        opt = e_lfanew + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        dd = opt + (96 if magic == 0x10B else 112)
        sec_rva, sec_size = struct.unpack_from("<II", data, dd + 4 * 8)  # directory 4 = security
        sections = []
        sh = opt + opt_size
        for i in range(min(nsec, 96)):
            raw = data[sh + 40 * i: sh + 40 * i + 8]
            if len(raw) < 8:
                break
            sections.append(raw.rstrip(b"\x00").decode("latin-1"))
        return {"valid": True, "machine": hex(machine), "is_dll": bool(chars & 0x2000),
                "is_64bit": magic == 0x20B, "timestamp": timestamp, "sections": sections,
                "has_signature_block": sec_size > 0, "signature_block_size": sec_size}
    except struct.error:
        return {"valid": False}


def verify_authenticode(data: bytes) -> Optional[dict]:
    """Cryptographic check with the optional 'signify' library."""
    try:
        from signify.authenticode import SignedPEFile
    except ImportError:
        return None
    try:
        pe = SignedPEFile(io.BytesIO(data))
        result, err = pe.explain_verify()
        return {"valid": str(result).endswith("OK"), "result": str(result), "error": str(err) if err else None}
    except Exception as exc:
        return {"valid": False, "result": "error", "error": str(exc)}


class YaraEngine:
    def __init__(self, rules_dir):
        self.available, self.error, self.rules, self.rule_files = False, None, None, []
        try:
            import yara
        except ImportError:
            self.error = "yara-python is not installed; YARA checks skipped"
            return
        files = {p.stem: str(p) for p in sorted(rules_dir.glob("*.yar"))}
        self.rule_files = list(files)
        try:
            self.rules = yara.compile(filepaths=files) if files else None
            self.available = self.rules is not None
            if not files:
                self.error = "no .yar files found"
        except Exception as exc:
            self.error = f"YARA rules failed to compile: {exc}"

    def scan(self, data: bytes) -> list:
        if not self.available:
            return []
        try:
            matches = self.rules.match(data=data, timeout=30)
        except Exception as exc:
            return [{"rule": "error", "error": str(exc)}]
        return [{"rule": m.rule, "namespace": m.namespace, "tags": list(m.tags), "meta": dict(m.meta)}
                for m in matches]


# ---------------------------------------------------------------- inspector
class FileInspector:
    def __init__(self, offline_intel, yara_engine: YaraEngine, online_intel=None):
        self.intel = offline_intel
        self.yara = yara_engine
        self.online = online_intel

    def inspect(self, filename: str, data: bytes) -> Tuple[List[Finding], dict]:
        findings: List[Finding] = []
        ext = extension_of(filename)
        hashes = compute_hashes(data)
        ftype = detect_type(data)
        entropy = shannon_entropy(data[:MAX_SCAN_BYTES])
        details = {"filename": filename, "claimed_extension": ext, "size_bytes": len(data),
                   "hashes": hashes, "file_type": ftype, "entropy": entropy}

        if not data:
            findings.append(make("file", "File is empty", 0))
            return findings, details

        findings += self._check_type(filename, ext, ftype)
        findings += self._check_known_bad(data, hashes)

        if ftype["id"] == "pe":
            pe_findings, details["pe"] = self._check_pe(data)
            findings += pe_findings

        container_findings, extra, container = self._check_container(data, ftype, ext)
        findings += container_findings
        details["container"] = container

        findings += self._check_strings(data + extra, ftype["id"])
        urls_findings, details["embedded_urls"] = self._check_embedded_urls(data + extra)
        findings += urls_findings
        findings += self._check_entropy(entropy, ftype["id"], len(data))

        yara_findings, details["yara"] = self._check_yara(data + extra)
        findings += yara_findings

        if self.online:
            online_findings, details["online"] = self._check_online(hashes["sha256"])
            findings += online_findings
        return findings, details

    # -- individual checks ------------------------------------------------
    def _check_type(self, filename, ext, ftype) -> List[Finding]:
        out = []
        tid, desc, expected = ftype["id"], ftype["description"], set(ftype["expected_exts"])
        out.append(make("magic-bytes", f"Detected true type: {desc}", 0, detected=tid))
        if tid != "unknown" and ext not in expected:
            if tid in EXECUTABLE_TYPES and ext not in EXECUTABLE_EXTS:
                out.append(make("magic-bytes",
                                f"Extension spoofing: named '.{ext or '(none)'}' but content is {desc}",
                                45, force_verdict=SUSPICIOUS, claimed=ext, actual=tid))
            elif not (tid == "text" and ext in TEXT_EXTS):
                out.append(make("magic-bytes",
                                f"Extension mismatch: '.{ext or '(none)'}' does not match {desc}",
                                15, claimed=ext, actual=tid))
        if tid in EXECUTABLE_TYPES or ext in EXECUTABLE_EXTS:
            out.append(make("file-type", f"Executable or script content ({desc})", 10))

        name = filename.lower()
        if "‮" in filename:
            out.append(make("filename", "Filename uses a right-to-left override character to hide its real extension",
                            40, force_verdict=SUSPICIOUS))
        parts = name.split(".")
        if len(parts) >= 3 and parts[-1] in EXECUTABLE_EXTS and parts[-2] in (
                "pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "mp3", "mp4", "zip"):
            out.append(make("filename", f"Double extension '.{parts[-2]}.{parts[-1]}' disguises an executable", 25))
        if re.search(r"\s{5,}\.\w+$", filename):
            out.append(make("filename", "Many spaces before the extension (hides the real extension)", 10))
        return out

    def _check_known_bad(self, data, hashes) -> List[Finding]:
        out = []
        if _EICAR in data[:256]:
            out.append(make("signature", "EICAR anti-virus test signature (harmless industry test file)",
                            100, force_verdict=MALICIOUS))
        hit = self.intel.lookup_hash(hashes["sha256"], hashes["md5"])
        if hit:
            out.append(make("hash-ioc", f"Hash matches threat feed: {hit['label']} (source: {hit['source']})",
                            90, force_verdict=MALICIOUS, **hit))
        return out

    def _check_pe(self, data):
        out = []
        pe = parse_pe(data)
        if not pe or not pe.get("valid"):
            out.append(make("pe", "MZ header without a valid PE structure (truncated or malformed executable)", 10))
            return out, pe
        verify = verify_authenticode(data) if pe["has_signature_block"] else None
        pe["authenticode"] = verify
        if not pe["has_signature_block"]:
            out.append(make("signature", "Executable is not digitally signed", 10))
        elif verify is None:
            out.append(make("signature", "Authenticode signature block present (not verified: 'signify' not installed)", 0))
        elif verify["valid"]:
            out.append(make("signature", "Valid Authenticode digital signature", -15))
        else:
            out.append(make("signature", f"Digital signature is INVALID or untrusted ({verify['result']})", 25))
        packers = [s for s in pe["sections"] if s.upper().startswith(("UPX", ".ASPACK", ".MPRESS", ".THEMIDA", ".VMP"))]
        if packers:
            out.append(make("pe", f"Packer section names found: {', '.join(packers)}", 15))
        if pe["timestamp"] == 0:
            out.append(make("pe", "Compile timestamp is zero (tampered header)", 5))
        return out, pe

    def _check_container(self, data, ftype, ext):
        """Look inside ZIP/OOXML without extracting to disk. Returns
        findings, extra bytes to scan (e.g. macro code) and a summary."""
        out, extra, summary = [], b"", None
        if ftype["id"] not in {"zip", "docx", "xlsx", "pptx", "jar", "apk", "odf"}:
            if ftype["id"] == "ole" and re.search(rb"(?i)_VBA_PROJECT|VBA\x00|Attribute VB_", data[:MAX_SCAN_BYTES]):
                out.append(make("office", "Legacy Office file contains VBA macros", 20))
            return out, extra, summary
        _, z, infos = _refine_zip(data)
        if z is None:
            out.append(make("archive", "Archive is corrupt or unreadable", 10))
            return out, extra, summary
        names = [i.filename for i in infos]
        summary = {"members": len(names), "sample": names[:25]}
        if any(i.flag_bits & 0x1 for i in infos):
            out.append(make("archive", "Archive contains password-protected (encrypted) members, which hide content from scanners", 15))
        inner_exec = [n for n in names if extension_of(n) in EXECUTABLE_EXTS]
        if inner_exec and ftype["id"] not in {"jar", "apk"}:
            out.append(make("archive", f"Archive contains executable/script files: {', '.join(inner_exec[:5])}", 20))
        total = sum(i.file_size for i in infos)
        packed = sum(i.compress_size for i in infos) or 1
        if total / packed > 200 and total > 100 * 1024 * 1024:
            out.append(make("archive", "Extreme compression ratio (possible zip bomb)", 25))
        macros = [i for i in infos if i.filename.lower().endswith("vbaproject.bin")]
        if macros:
            macro_ext = ext in {"docm", "xlsm", "pptm", "dotm", "xltm"}
            pts = 20 if macro_ext else 30
            why = "Document contains VBA macros" + ("" if macro_ext else f" although named '.{ext}' (macro-free type)")
            out.append(make("office", why, pts))
            info = macros[0]
            if info.file_size <= MAX_INNER_READ:
                try:
                    extra += z.read(info)
                except Exception:
                    pass
        return out, extra, summary

    def _check_strings(self, data, type_id) -> List[Finding]:
        low = data[:MAX_SCAN_BYTES].lower()
        found, total = [], 0
        for pattern, pts, reason, only in STRING_INDICATORS:
            if only and type_id not in only:
                continue
            if re.search(pattern, low):
                found.append((pts, reason))
        out = []
        for pts, reason in sorted(found, reverse=True):
            use = max(0, min(pts, STRING_POINTS_CAP - total))
            total += use
            out.append(make("static-strings", reason, use))
        if type_id.startswith("script") or type_id in {"text", "html", "hta"}:
            if B64_RE.search(data[:MAX_SCAN_BYTES]):
                out.append(make("static-strings", "Long Base64 blob in a text/script file (possible hidden payload)", 10))
        return out

    def _check_embedded_urls(self, data):
        urls = sorted({m.decode("latin-1").rstrip("'\")>,;") for m in URL_RE.findall(data[:MAX_SCAN_BYTES])})[:50]
        out = []
        for u in urls:
            hit = self.intel.lookup_url(u)
            if hit:
                out.append(make("url-ioc", f"Contains a URL listed in the threat feed: {u} ({hit['threat']})",
                                40, force_verdict=SUSPICIOUS, url=u))
        return out, urls

    def _check_entropy(self, entropy, type_id, size) -> List[Finding]:
        if size < 1024:
            return []
        if type_id == "pe" and entropy > 7.2:
            return [make("entropy", f"High entropy executable ({entropy}/8): likely packed or encrypted", 15)]
        if type_id in {"unknown"} and entropy > 7.5:
            return [make("entropy", f"High-entropy unknown data ({entropy}/8): possible encrypted payload", 10)]
        return []

    def _check_yara(self, data):
        out = []
        if not self.yara.available:
            out.append(make("yara", f"YARA unavailable: {self.yara.error}", 0))
            return out, []
        matches = self.yara.scan(data)
        for m in matches:
            if m.get("rule") == "error":
                out.append(make("yara", f"YARA scan error: {m['error']}", 0))
                continue
            meta = m["meta"]
            pts = int(meta.get("score", 25))
            forced = meta.get("verdict")
            forced = {"malicious": MALICIOUS, "suspicious": SUSPICIOUS}.get(str(forced).lower())
            out.append(make("yara", f"YARA rule {m['rule']}: {meta.get('description', 'matched')}",
                            pts, force_verdict=forced, rule=m["rule"]))
        return out, matches

    def _check_online(self, sha256):
        out, info = [], {}
        vt = self.online.virustotal_file(sha256)
        if vt is not None:
            info["virustotal"] = vt
            if vt.get("known"):
                mal, sus = vt.get("malicious", 0), vt.get("suspicious", 0)
                if mal >= 5:
                    out.append(make("virustotal", f"VirusTotal: {mal} engines flag this hash as malicious", 80,
                                    force_verdict=MALICIOUS))
                elif mal + sus > 0:
                    out.append(make("virustotal", f"VirusTotal: {mal} malicious / {sus} suspicious detections", 30))
                else:
                    out.append(make("virustotal", "VirusTotal: hash known, no detections", -5))
        uh = self.online.urlhaus_hash(sha256)
        if uh is not None:
            info["urlhaus"] = uh
            if uh.get("known"):
                out.append(make("urlhaus", f"URLhaus: known malware payload ({uh.get('signature') or 'unnamed'})",
                                90, force_verdict=MALICIOUS))
        return out, info
