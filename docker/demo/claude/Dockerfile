# syntax=docker/dockerfile:1
FROM demo_client
ARG TARGETARCH
ENV CLAUDE_CONFIG_DIR=/home/agent/.claude \
    DISABLE_AUTOUPDATER=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    ENABLE_CLAUDEAI_MCP_SERVERS=false
USER root
COPY docker/demo/claude/install.py /tmp/install-claude.py
RUN python /tmp/install-claude.py "$TARGETARCH" \
    && rm /tmp/install-claude.py \
    && install -d -o agent -g agent -m 0700 /home/agent/.claude \
    && rm /home/agent/project/opencode.json /opt/demo-project/opencode.json
USER agent
