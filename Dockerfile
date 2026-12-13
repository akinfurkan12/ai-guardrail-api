
FROM python:3.11-slim

RUN apt-get update && apt-get install -y g++ \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN g++ -O3 -shared -fPIC guardrail.cpp -o guardrail.so

CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT:-10000}"]
