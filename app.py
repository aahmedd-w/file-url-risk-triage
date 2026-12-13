"""Web dashboard and JSON API.

Run:  python app.py      then open http://127.0.0.1:5000
"""
from pathlib import Path

from flask import Flask, Response, abort, flash, jsonify, redirect, render_template, request, url_for

from scanner import reports
from scanner.config import Config
from scanner.service import ScanService

VERDICTS = ["Clean", "Suspicious", "Malicious"]


def create_app(config=Config) -> Flask:
    app = Flask(__name__)
    app.config["SECRET_KEY"] = config.SECRET_KEY
    app.config["MAX_CONTENT_LENGTH"] = config.MAX_UPLOAD_MB * 1024 * 1024
    service = ScanService(config)
    app.extensions["scan_service"] = service

    @app.context_processor
    def inject():
        return {"mode": service.mode, "verdicts": VERDICTS}

    # ------------------------------------------------------------ pages
    @app.get("/")
    def index():
        return render_template("index.html", stats=service.store.stats(),
                               recent=service.store.search(limit=8), max_mb=config.MAX_UPLOAD_MB)

    @app.post("/scan/file")
    def scan_file():
        upload = request.files.get("file")
        if not upload or not upload.filename:
            flash("Choose a file to scan.", "error")
            return redirect(url_for("index"))
        result = service.scan_file(upload.filename, upload.read())
        return redirect(url_for("scan_detail", scan_id=result["id"]))

    @app.post("/scan/url")
    def scan_url():
        url = request.form.get("url", "").strip()
        if not url:
            flash("Enter a URL to analyse.", "error")
            return redirect(url_for("index"))
        if len(url) > 4096:
            flash("URL is too long (max 4096 characters).", "error")
            return redirect(url_for("index"))
        result = service.scan_url(url)
        return redirect(url_for("scan_detail", scan_id=result["id"]))

    @app.get("/scan/<int:scan_id>")
    def scan_detail(scan_id):
        scan = service.store.get(scan_id) or abort(404)
        return render_template("result.html", scan=scan)

    @app.get("/history")
    def history():
        q, verdict, kind = (request.args.get(k, "").strip() for k in ("q", "verdict", "kind"))
        rows = service.store.search(q, verdict if verdict in VERDICTS else "", kind if kind in ("file", "url") else "")
        return render_template("history.html", rows=rows, q=q, verdict=verdict, kind=kind)

    # ------------------------------------------------------------ exports
    @app.get("/scan/<int:scan_id>/report.json")
    def export_scan_json(scan_id):
        scan = service.store.get(scan_id) or abort(404)
        return _download(reports.to_json(scan), f"scan-{scan_id}.json", "application/json")

    @app.get("/scan/<int:scan_id>/report.html")
    def export_scan_html(scan_id):
        scan = service.store.get(scan_id) or abort(404)
        css = (Path(app.static_folder) / "style.css").read_text(encoding="utf-8")
        html = render_template("report.html", scan=scan, css=css)
        return _download(html, f"scan-{scan_id}.html", "text/html")

    @app.get("/history/export.<fmt>")
    def export_history(fmt):
        q, verdict, kind = (request.args.get(k, "").strip() for k in ("q", "verdict", "kind"))
        rows = service.store.search(q, verdict, kind, limit=100000)
        if fmt == "csv":
            return _download(reports.history_csv(rows), "scan-history.csv", "text/csv")
        if fmt == "json":
            return _download(reports.to_json(rows), "scan-history.json", "application/json")
        abort(404)

    # ------------------------------------------------------------ JSON API
    @app.post("/api/scan/file")
    def api_scan_file():
        upload = request.files.get("file")
        if not upload or not upload.filename:
            return jsonify(error="multipart field 'file' is required"), 400
        return jsonify(service.scan_file(upload.filename, upload.read()))

    @app.post("/api/scan/url")
    def api_scan_url():
        url = ((request.get_json(silent=True) or {}).get("url") or request.form.get("url", "")).strip()
        if not url:
            return jsonify(error="'url' is required"), 400
        return jsonify(service.scan_url(url))

    @app.get("/api/scans")
    def api_scans():
        return jsonify(service.store.search(request.args.get("q", ""), request.args.get("verdict", ""),
                                            request.args.get("kind", "")))

    @app.errorhandler(413)
    def too_large(_):
        flash(f"File is larger than the {config.MAX_UPLOAD_MB} MB limit.", "error")
        return redirect(url_for("index"))

    return app


def _download(body: str, filename: str, mimetype: str) -> Response:
    return Response(body, mimetype=mimetype,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


if __name__ == "__main__":
    # 127.0.0.1 only: the dashboard is not exposed to the network.
    create_app().run(host="127.0.0.1", port=5000, debug=False)
