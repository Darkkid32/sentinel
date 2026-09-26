FROM python:3.12-slim
WORKDIR /srv/sentinel
RUN pip install --no-cache-dir fastapi "uvicorn[standard]" pydantic
COPY common ./common
COPY oast ./oast
ENV PYTHONPATH=/srv/sentinel
EXPOSE 8200
CMD ["uvicorn", "oast.service:app", "--host", "0.0.0.0", "--port", "8200"]
