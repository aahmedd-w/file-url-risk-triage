# Data dictionary

## Inputs
| Input | Type | Validation |
|---|---|---|
| Uploaded file | bytes + original file name | max 25 MB (`TRIAGE_MAX_UPLOAD_MB`); any type accepted; never executed |
| URL | text | required, max 4096 characters; `http://` assumed if no scheme; `javascript:` / `data:` flagged |

## Table `scans` (SQLite, `instance/scans.db`)
| Column | Type | Meaning |
|---|---|---|
| id | INTEGER | scan id |
| created_at | TEXT (ISO-8601 UTC) | when the scan ran |
| kind | TEXT `file` / `url` | what was scanned |
| target | TEXT | file name or submitted URL |
| sha256, md5 | TEXT | file hashes (NULL for URLs) |
| detected_type | TEXT | true file type from magic bytes (e.g. `pe`, `pdf`, `docx`) |
| risk_score | INTEGER 0-100 | capped sum of finding points |
| verdict | TEXT | `Clean` (<30), `Suspicious` (30-69), `Malicious` (>=70, or forced by an IOC match) |
| reasons_json | JSON list | reasons with positive points, highest first |
| findings_json | JSON list | every finding: `check`, `reason`, `points`, `severity`, `force_verdict`, `evidence` |
| details_json | JSON object | engine details (hashes, PE info, URL parts, isolation record ...) |
| duration_ms | REAL | scan time |

## Offline feeds (`data/ioc/`)
| File | Columns |
|---|---|
| hash_iocs.csv | sha256, md5, label, source |
| url_iocs.csv | url, host, threat, source (match on exact URL or whole host) |
| allowlist.txt | one registered domain per line |

## Finding severity
Points 1-14 low, 15-29 medium, 30-59 high, 60+ critical, 0 or less info.
