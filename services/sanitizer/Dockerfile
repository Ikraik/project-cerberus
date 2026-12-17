FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cerberus ./cerberus
COPY services/__init__.py ./services/__init__.py
COPY services/sanitizer ./services/sanitizer

EXPOSE 8001

CMD ["uvicorn", "services.sanitizer.app:app", "--host", "0.0.0.0", "--port", "8001"]
