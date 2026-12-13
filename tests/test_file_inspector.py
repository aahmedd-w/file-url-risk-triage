import hashlib

import pytest

from scanner.file_inspector import compute_hashes, detect_type, parse_pe, shannon_entropy
from tools import samples_lib as S


# ---------- magic bytes ---------------------------------------------------
@pytest.mark.parametrize("data,expected", [
    (S.minimal_pe(), "pe"),
    (S.minimal_png(), "png"),
    (S.minimal_pdf(), "pdf"),
    (S.ooxml("word"), "docx"),
    (S.ooxml("xl"), "xlsx"),
    (S.plain_zip({"a.txt": b"x"}), "zip"),
    (b"\x7fELF\x02\x01\x01" + b"\x00" * 20, "elf"),
    (b"\xff\xd8\xff\xe0" + b"\x00" * 20, "jpeg"),
    (b"hello world\n", "text"),
    (S.PS_CRADLE, "script-powershell"),
    (b"@echo off\r\necho hi\r\n", "script-batch"),
    (bytes(range(256)) * 4, "unknown"),
])
def test_detect_type(data, expected):
    assert detect_type(data)["id"] == expected


def test_hashes_match_hashlib():
    data = b"abc"
    h = compute_hashes(data)
    assert h["md5"] == hashlib.md5(data).hexdigest()
    assert h["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_entropy_bounds():
    assert shannon_entropy(b"") == 0
    assert shannon_entropy(b"aaaa") == 0
    assert shannon_entropy(bytes(range(256))) == 8.0


def test_parse_pe_reads_sections_and_signature_flag():
    pe = parse_pe(S.minimal_pe(sections=(b"UPX0", b"UPX1"), signed=True))
    assert pe["valid"] and pe["sections"] == ["UPX0", "UPX1"]
    assert pe["has_signature_block"] is True
    assert parse_pe(b"MZ" + b"\x00" * 10)["valid"] is False   # truncated header


# ---------- full inspection ----------------------------------------------
def _reasons(result):
    return " | ".join(f["reason"] for f in result["findings"])


def test_extension_spoofing_detected(service):
    r = service.scan_file("invoice.pdf", S.minimal_pe(), save=False)
    assert "Extension spoofing" in _reasons(r)
    assert r["verdict"] in ("Suspicious", "Malicious")


def test_clean_text_is_clean(service):
    r = service.scan_file("notes.txt", b"just some meeting notes\n", save=False)
    assert r["verdict"] == "Clean" and r["risk_score"] < 30


def test_double_extension_and_rtlo(service):
    assert "Double extension" in _reasons(service.scan_file("cv.pdf.exe", S.minimal_pe(), save=False))
    assert "right-to-left" in _reasons(service.scan_file("a‮txt.exe", S.minimal_pe(), save=False))


def test_known_bad_hash_is_malicious(service):
    r = service.scan_file("sample.bin", S.KNOWN_BAD, save=False)
    assert r["verdict"] == "Malicious"
    assert any(f["check"] == "hash-ioc" for f in r["findings"])


def test_eicar_is_malicious(service):
    r = service.scan_file("eicar.com", S.EICAR, save=False)
    assert r["verdict"] == "Malicious"


def test_macro_document(service):
    r = service.scan_file("invoice.docx", S.ooxml("word", S.MACRO_CODE), save=False)
    assert "VBA macros" in _reasons(r)
    assert r["verdict"] == "Malicious"


def test_ransom_note(service):
    r = service.scan_file("README.txt", S.RANSOM_NOTE, save=False)
    assert "Shadow Copies" in _reasons(r)
    assert r["verdict"] == "Malicious"


def test_embedded_ioc_url_in_script(service):
    r = service.scan_file("update.ps1", S.PS_CRADLE, save=False)
    assert any(f["check"] == "url-ioc" for f in r["findings"])
    assert "http://dropper-cdn.example/stage2.ps1" in r["details"]["embedded_urls"]


def test_pdf_javascript(service):
    r = service.scan_file("form.pdf", S.minimal_pdf(b"/OpenAction << /S /JavaScript >>"), save=False)
    assert "PDF contains JavaScript" in _reasons(r)
    assert r["verdict"] != "Clean"


def test_archive_with_executable(service):
    r = service.scan_file("setup.zip", S.plain_zip({"setup.exe": S.minimal_pe()}), save=False)
    assert "executable/script files" in _reasons(r)


def test_corrupt_zip_does_not_crash(service):
    r = service.scan_file("broken.zip", b"PK\x03\x04garbage-not-a-zip", save=False)
    assert "corrupt" in _reasons(r).lower()


def test_empty_file(service):
    r = service.scan_file("empty.txt", b"", save=False)
    assert r["verdict"] == "Clean" and r["details"]["size_bytes"] == 0


def test_uploaded_file_is_deleted(service, config):
    r = service.scan_file("invoice.pdf", S.minimal_pe(), save=False)
    assert r["details"]["isolation"]["deleted"] is True
    assert list(config.QUARANTINE_DIR.iterdir()) == []   # nothing left behind
