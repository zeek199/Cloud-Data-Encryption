FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
RUN useradd --system app && mkdir encrypted_store && chown app encrypted_store
USER app

# Hypercorn accepts cleartext HTTP/2, which Cloud Run needs for uploads over 32 MB.
CMD ["sh", "-c", "exec hypercorn app.main:app --bind 0.0.0.0:${PORT:-8080}"]
