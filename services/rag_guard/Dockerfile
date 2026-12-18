FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY cerberus ./cerberus
COPY services/__init__.py ./services/__init__.py
COPY services/rag_guard ./services/rag_guard

EXPOSE 8004

CMD ["uvicorn", "services.rag_guard.app:app", "--host", "0.0.0.0", "--port", "8004"]
