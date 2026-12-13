# File & URL Risk Triage Scanner

CN5010 CyberOps defensive project. A web dashboard where an analyst uploads a
file or submits a URL and gets a **risk score (0-100)**, a verdict
(**Clean / Suspicious / Malicious**) and the **reasons** behind it, with a
searchable history and exportable reports.

## Features
**File inspection** (static only, never executed)
- True type from magic bytes, and extension-spoofing detection (`invoice.pdf` that is really an `.exe`)
- Filename tricks: double extensions, right-to-left override, padding spaces
- MD5 / SHA-1 / SHA-256 and offline hash IOC lookup
- Windows PE: signature present / valid (with optional `signify`), packer sections, header anomalies
- Static indicators: injection APIs, encoded PowerShell, download cradles, ransomware commands, PDF JavaScript / launch actions
- Office / ZIP containers: VBA macros, executables inside archives, encrypted members, zip-bomb ratio
- Entropy (packed or encrypted content) and YARA rules in `rules/`
- Isolation: a random, extension-less, read-only copy in a private temp folder, deleted after the scan (recorded in each result)

**URL analysis** (text only by default: the URL is never opened)
- IP hosts, `@` tricks, odd ports, punycode / look-alike domains, abused TLDs, shorteners, deep subdomains, random-looking domains
- Brand impersonation and phishing keywords, risky download extensions, embedded redirect parameters, encoding tricks
- Offline URL / host IOC feed, allowlist of well-known domains
- Optional: VirusTotal and URLhaus APIs, redirect following (HEAD requests only)

**Triage and reporting**: score gauge, ranked reasons, full findings table, history search (name, URL, hash, type, reason) with filters, CSV / JSON history export, per-scan HTML / JSON report, JSON API.

## Setup (Windows PowerShell)
```powershell
python -m venv $env:USERPROFILE\.venvs\cn5010-triage
& $env:USERPROFILE\.venvs\cn5010-triage\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```
(The virtual environment lives in a short path because Windows can fail to
install pip packages when the project folder's path is very long.)

On Windows, Microsoft Defender removes the EICAR test file as soon as it is
written to the quarantine folder. The scanner detects this, analyses the
in-memory copy instead, and adds a "Host antivirus blocked" finding.
Then open http://127.0.0.1:5000

## Tests and evaluation
```powershell
python -m pytest -v
python -m tools.make_samples      # harmless demo files in .\samples
python -m tools.evaluate          # metrics vs IOC-only baseline -> .\results
```

## Configuration (environment variables)
| Variable | Default | Meaning |
|---|---|---|
| `TRIAGE_ONLINE` | `0` | `1` enables VirusTotal / URLhaus lookups (hashes and URLs only; files are never uploaded) |
| `VIRUSTOTAL_API_KEY` | | your VirusTotal key |
| `URLHAUS_AUTH_KEY` | | your abuse.ch Auth-Key |
| `TRIAGE_FOLLOW_REDIRECTS` | `0` | `1` follows redirects (contacts the URL, so get supervisor approval) |
| `TRIAGE_SUSPICIOUS_AT` / `TRIAGE_MALICIOUS_AT` | `30` / `70` | verdict thresholds |
| `TRIAGE_MAX_UPLOAD_MB` | `25` | upload limit |

Offline mode is the default, so every result is reproducible without
credentials (CN5010 Section 5). To use real threat data offline, download a
URLhaus or MalwareBazaar CSV dump and run
`python -m tools.import_feeds urlhaus <file>` (or `bazaar <file>`).

## Safety scope
- No file is executed, opened by another program, or uploaded to a third party.
- Test data is synthetic (`tools/samples_lib.py`): files contain only the patterns the scanner looks for, not working malware. IOC entries use reserved test domains (`.example`, `.test`, `.invalid`).
- The dashboard listens on 127.0.0.1 only. For stronger isolation use the `Dockerfile`.

## Project layout
```
app.py                       Flask dashboard + JSON API
scanner/file_inspector.py    file checks
scanner/url_analyzer.py      URL checks
scanner/scoring.py           explainable scoring
scanner/sandbox.py           isolation + deletion
scanner/intel.py             offline / online threat intel
scanner/storage.py           SQLite history
rules/*.yar                  YARA rules
data/ioc/                    offline feeds
tools/                       sample files, evaluation, feed import
tests/                       pytest suite
docs/data_dictionary.md      data dictionary
```
