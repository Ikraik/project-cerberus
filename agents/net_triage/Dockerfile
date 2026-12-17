FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cerberus ./cerberus
COPY services/__init__.py ./services/__init__.py
COPY services/workers ./services/workers
COPY agents/net_triage/worker.py ./worker.py

CMD ["python", "worker.py"]
