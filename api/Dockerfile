FROM python:3.12-slim
WORKDIR /srv/sentinel
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY common ./common
COPY api ./api
COPY worker ./worker
COPY checks ./checks
COPY oast ./oast
COPY db ./db
ENV PYTHONPATH=/srv/sentinel
EXPOSE 8000
# --no-proxy-headers: the app must see the TRUE TCP peer in
# request.client.host. Uvicorn >= 0.30 enables proxy-headers by default and
# would otherwise rewrite request.client from X-Forwarded-For for loopback
# peers, which would let a spoofed header bypass the SENTINEL_TRUSTED_PROXIES
# trust check in common/rate_limit.py. X-Forwarded-For is interpreted ONLY by
# the app's trusted-proxy logic (see docs/DEPLOYMENT_HARDENING.md section 7).
CMD ["sh", "-c", "python -m db.migrate && uvicorn api.app.main:app --host 0.0.0.0 --port 8000 --no-proxy-headers"]
