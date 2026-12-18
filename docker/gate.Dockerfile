FROM mitmproxy/mitmproxy:12.3.2
RUN pip install --no-cache-dir httpx==0.28.1
COPY src/bitgate /app/bitgate
COPY world/mkcerts.py /app/world/mkcerts.py
ENV PYTHONPATH=/app
