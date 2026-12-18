FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cerberus ./cerberus
COPY services/__init__.py ./services/__init__.py
COPY services/rate_budget ./services/rate_budget

EXPOSE 8005

CMD ["uvicorn", "services.rate_budget.app:app", "--host", "0.0.0.0", "--port", "8005"]
