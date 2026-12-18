FROM python:3.12-alpine
# github.com/DomynAI/domyn-agents (Apache-2.0), commit 7f57edc2ce8764d6bbc7d23b905b3ec6e7775bf3
ADD --checksum=sha256:183c28c8d784341c88d17006ccf48e7c4b1d4512f64dcf939c1deb4b3f9fc77c \
    https://raw.githubusercontent.com/DomynAI/domyn-agents/7f57edc2ce8764d6bbc7d23b905b3ec6e7775bf3/domyn/agents/tools/builtin/backends/docker/egress_proxy.py \
    /opt/egress_proxy.py
COPY baselines/domyn_proxy/run.py /opt/run.py
ENTRYPOINT ["python", "-u", "/opt/run.py"]
