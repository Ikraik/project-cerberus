FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cerberus_core.py ./
COPY agents/net_triage/worker.py ./worker.py

CMD ["python", "worker.py"]
