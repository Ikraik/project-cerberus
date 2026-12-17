FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cerberus ./cerberus
COPY services ./services
COPY cerberus_core.py broker_api.py ./

EXPOSE 8000

CMD ["uvicorn", "services.broker.app:app", "--host", "0.0.0.0", "--port", "8000"]
