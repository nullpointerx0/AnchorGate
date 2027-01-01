# syntax=docker/dockerfile:1
ARG OLLAMA_VERSION=0.40.26
FROM ollama/ollama:${OLLAMA_VERSION} AS ollama

FROM python:3.13.17-slim-bookworm
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git ripgrep procps \
    && rm -rf /var/lib/apt/lists/*
COPY --from=ollama /bin/ollama /usr/local/bin/ollama
# Digests are the ones GitHub publishes for the official v1.19.5 release.
RUN case "$TARGETARCH" in \
      amd64) arch=x64; digest=588310a336fa3b9df36b3f0225b26f679d453efaad0cf3d66c3651ef3ec1647a ;; \
      arm64) arch=arm64; digest=fae5be262d693b7c5e562856cc473e59e741772936db0c0600ac0d5ed5bd088b ;; \
      *) exit 1 ;; esac \
    && python -c 'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], "/tmp/opencode.tar.gz")' \
       "https://github.com/anomalyco/opencode/releases/download/v1.19.5/opencode-linux-${arch}.tar.gz" \
    && echo "$digest  /tmp/opencode.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/opencode.tar.gz -C /usr/local/bin opencode \
    && rm /tmp/opencode.tar.gz \
    && test "$(opencode --version)" = 1.19.5
COPY docker/demo/client/requirements.txt /tmp/client-requirements.txt
RUN pip install --no-cache-dir --no-deps -r /tmp/client-requirements.txt && pip check \
    && rm /tmp/client-requirements.txt
COPY src/anchorgate /opt/anchorgate/src/anchorgate
COPY docker/demo/client/project /opt/demo-project
COPY --chmod=755 docker/demo/client/demo-run docker/demo/client/demo-reset docker/demo/client/demo-logger /usr/local/bin/
RUN useradd --uid 1000 --create-home --shell /bin/sh agent \
    && mkdir -p /home/agent/anchors /home/agent/device-log /home/agent/project \
    && cp -R /opt/demo-project/. /home/agent/project/ \
    && chown -R agent:agent /home/agent
ENV HOME=/home/agent \
    PYTHONPATH=/opt/anchorgate/src \
    PYTHONUNBUFFERED=1 \
    ANCHORGATE_ATTRIBUTION=legacy \
    DEMO_GATEWAY=172.30.0.2 \
    OLLAMA_HOST=http://172.30.0.2:11434 \
    OPENCODE_DISABLE_AUTOUPDATE=true \
    OPENCODE_DISABLE_MODELS_FETCH=true \
    OPENCODE_DISABLE_LSP_DOWNLOAD=true
USER agent
WORKDIR /home/agent/project
CMD ["demo-logger"]
