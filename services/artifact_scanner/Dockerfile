FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cerberus ./cerberus
COPY services/__init__.py ./services/__init__.py
COPY services/artifact_scanner ./services/artifact_scanner

EXPOSE 8002

CMD ["uvicorn", "services.artifact_scanner.app:app", "--host", "0.0.0.0", "--port", "8002"]
