# The open-source Domyn agents harness (github.com/DomynAI/domyn-agents, Apache-2.0)
# installed from public PyPI only, every package pinned by constraints.txt.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 PIP_ROOT_USER_ACTION=ignore
WORKDIR /rig
COPY constraints.txt /rig/constraints.txt
RUN pip install --index-url https://pypi.org/simple -c /rig/constraints.txt domyn==0.5.8
COPY rig.py mcp_server.py /rig/
ENTRYPOINT ["python", "/rig/rig.py"]
