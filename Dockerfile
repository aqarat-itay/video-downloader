FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN pip install --no-cache-dir \
      "fastapi==0.115.6" "uvicorn[standard]==0.34.0" \
      "python-multipart==0.0.20" "yt-dlp==2026.10.21" "curl_cffi==0.13.0"

COPY app.py ./

ENV DATA_DIR=/data JOB_TTL_SECONDS=3600 CLEANUP_INTERVAL_SECONDS=120
RUN mkdir -p /data
EXPOSE 7860

CMD ["sh", "-c", "python -m uvicorn app:app --host 0.0.0.0 --port ${PORT:-7860}"]
