FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cerberus ./cerberus
COPY services/__init__.py ./services/__init__.py
COPY services/broker ./services/broker

EXPOSE 8000

CMD ["uvicorn", "services.broker.app:app", "--host", "0.0.0.0", "--port", "8000"]
