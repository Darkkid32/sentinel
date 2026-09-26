FROM mcr.microsoft.com/playwright/python:v1.49.0-jammy
WORKDIR /srv/sentinel
RUN pip install --no-cache-dir fastapi "uvicorn[standard]" pydantic pydantic-settings httpx
COPY common ./common
COPY browser_worker ./browser_worker
ENV PYTHONPATH=/srv/sentinel
EXPOSE 8100
CMD ["uvicorn", "browser_worker.service:app", "--host", "0.0.0.0", "--port", "8100"]
