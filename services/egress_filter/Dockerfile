FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cerberus ./cerberus
COPY services/__init__.py ./services/__init__.py
COPY services/egress_filter ./services/egress_filter

EXPOSE 8003

CMD ["uvicorn", "services.egress_filter.app:app", "--host", "0.0.0.0", "--port", "8003"]
