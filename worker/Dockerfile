FROM python:3.12-slim
WORKDIR /srv/sentinel
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY common ./common
COPY worker ./worker
COPY checks ./checks
COPY oast ./oast
COPY db ./db
# The control worker (sentinel.scheduler_tick / sentinel.reaper_tick) imports
# api.app.routers.scans.enqueue_scan to re-dispatch scans through the normal
# API dispatch path. Without this the control worker fails at task time with
# ModuleNotFoundError (host staging masks it via PYTHONPATH).
COPY api ./api
ENV PYTHONPATH=/srv/sentinel
# WS-1: the scan worker consumes ONLY the `celery` queue. Control-plane tasks
# (sentinel.scheduler_tick, sentinel.reaper_tick) are routed to the `control`
# queue (task_routes in common/celery_app.py) and run on the privileged
# control-worker, which holds the API tier's credentials.
CMD ["sh", "-c", "python -m db.migrate && celery -A common.celery_app:celery worker --loglevel=info --concurrency=4 -Q celery"]
