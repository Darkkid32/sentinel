FROM python:3.12-slim
WORKDIR /srv/target
COPY test_target/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY test_target ./test_target
EXPOSE 8099
CMD ["uvicorn", "test_target.app:app", "--host", "0.0.0.0", "--port", "8099"]
