FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
LABEL org.opencontainers.image.source="https://github.com/Juwon1405/agentic-dfir" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 HOME=/tmp \
    PYTHONPATH=/app/dfir_agent/src:/app/dfir_audit/src:/app/dfir_corr/src:/app/dfir_mcp/src \
    DFIR_EVIDENCE_ROOT=/evidence DFIR_DERIVED_ROOT=/tmp/derived
WORKDIR /app
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates sleuthkit tshark yara \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir /evidence /results \
    && groupadd -g 10001 examiner \
    && useradd -M -u 10001 -g examiner -s /usr/sbin/nologin examiner
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt && python -m pip check
COPY LICENSE analyze.py ./
COPY dfir_agent/src/dfir_agent/ dfir_agent/src/dfir_agent/
COPY dfir_audit/src/dfir_audit/ dfir_audit/src/dfir_audit/
COPY dfir_corr/src/dfir_corr/ dfir_corr/src/dfir_corr/
COPY dfir_corr/correlation-rules.yaml dfir_corr/
COPY dfir_mcp/src/dfir_mcp/ dfir_mcp/src/dfir_mcp/
COPY dfir_playbook/ dfir_playbook/
COPY dfir_sigma/ dfir_sigma/
USER 10001:10001
RUN python analyze.py --version && python -c 'from dfir_mcp import list_tools; assert len(list_tools()) == 120'
CMD ["python", "analyze.py", "--evidence", "/evidence", "--preflight"]
