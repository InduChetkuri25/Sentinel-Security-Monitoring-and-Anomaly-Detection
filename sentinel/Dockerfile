FROM python:3.12-slim
WORKDIR /app
COPY sentinel/requirements.txt /app/requirements.txt
RUN --mount=type=secret,id=pip_ca,required=false \
    if [ -f /run/secrets/pip_ca ]; then export PIP_CERT=/run/secrets/pip_ca; fi \
    && pip install --no-cache-dir -r /app/requirements.txt \
    && groupadd --system sentinel \
    && useradd --system --gid sentinel --home-dir /data sentinel \
    && install -d -o sentinel -g sentinel /data
COPY sentinel /app/sentinel
RUN chmod -R a+rX /app/sentinel
USER sentinel
ENV PORT=3000 SENTINEL_DB=/data/sentinel.sqlite3
VOLUME ["/data"]
EXPOSE 3000
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${PORT} --workers 1 --threads 4 --timeout 90 'sentinel.app:create_app()'"]
