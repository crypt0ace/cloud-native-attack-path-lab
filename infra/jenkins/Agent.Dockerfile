ARG JENKINS_IMAGE
ARG BUILDKIT_IMAGE
FROM ${JENKINS_IMAGE} AS java
FROM ${BUILDKIT_IMAGE} AS buildkit
FROM python:3.13.18-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 JAVA_HOME=/opt/java/openjdk PATH=/opt/java/openjdk/bin:$PATH
RUN apt-get update && apt-get install -y --no-install-recommends git skopeo ca-certificates curl && rm -rf /var/lib/apt/lists/*
COPY --from=java /opt/java/openjdk /opt/java/openjdk
COPY --from=buildkit /usr/bin/buildctl /usr/local/bin/buildctl
COPY downloads/trivy downloads/gitleaks /usr/local/bin/
RUN python -m venv /opt/scanners && /opt/scanners/bin/pip install --no-cache-dir semgrep==1.189.0
COPY requirements.txt requirements-dev.txt /tmp/requirements/
RUN python -m venv /opt/app-tests && /opt/app-tests/bin/pip install --no-cache-dir --require-hashes -r /tmp/requirements/requirements-dev.txt
COPY control/ /opt/control/
COPY agent.sh /usr/local/bin/lab-agent
RUN chmod 0755 /usr/local/bin/lab-agent && mkdir -p /home/agent && chown 1000:1000 /home/agent
ENV HOME=/home/agent
WORKDIR /home/agent
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/lab-agent"]
