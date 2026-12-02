FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && addgroup --system connector \
    && adduser --system --ingroup connector connector
COPY app ./app
RUN mkdir -p /var/lib/idsf && chown -R connector:connector /app /var/lib/idsf
USER connector
EXPOSE 8081
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8081"]
