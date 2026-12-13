# Isolated runtime: non-root user, read-only filesystem, scratch space only in /tmp.
#   docker build -t triage-scanner .
#   docker run --rm -p 127.0.0.1:5000:5000 --read-only --tmpfs /tmp \
#       --cap-drop ALL --security-opt no-new-privileges triage-scanner
# For offline evaluation runs with no network at all:
#   docker run --rm --network none --read-only --tmpfs /tmp triage-scanner python -m tools.evaluate
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    TRIAGE_DB=/tmp/data/scans.db TRIAGE_QUARANTINE=/tmp/quarantine
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd --create-home scanner
USER scanner
EXPOSE 5000
CMD ["python", "-c", "from app import create_app; create_app().run(host='0.0.0.0', port=5000)"]
