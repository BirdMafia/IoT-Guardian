# Home sensor hub. Runs on Raspberry Pi (arm64) and x86-64.
FROM python:3.13-slim

RUN useradd --system --uid 10001 --home-dir /data guardian \
 && mkdir -p /data && chown guardian /data
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY iot_guardian ./iot_guardian
RUN pip install --no-cache-dir . && rm -rf /root/.cache

USER guardian
VOLUME ["/data"]
EXPOSE 8765 8443
# With --network host on Linux, 8765 stays on the host's loopback for a local
# HTTPS proxy (tailscale serve) and 8443 serves sensors on the home network.
ENTRYPOINT ["iot-guardian"]
CMD ["hub", "--data", "/data", "--lan"]
HEALTHCHECK --interval=60s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/healthz', timeout=4)"
