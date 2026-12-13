FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10001 -m studio && mkdir /data && chown studio:studio /data
COPY studio_gateway ./studio_gateway
USER studio
ENV STUDIO_DATA=/data PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["uvicorn","studio_gateway.app:factory","--factory","--host","0.0.0.0","--port","8080","--no-access-log","--workers","1"]
