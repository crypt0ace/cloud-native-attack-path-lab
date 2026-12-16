FROM python:3.13.18-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS dependencies
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /service
COPY requirements.txt .
RUN python -m pip install --require-hashes -r requirements.txt

FROM dependencies AS test
COPY requirements-dev.txt .
RUN python -m pip install --require-hashes -r requirements-dev.txt
COPY app ./app
COPY scripts/lab.py ./scripts/lab.py
COPY tests ./tests
USER 10001:10001
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"]

FROM dependencies AS runtime
COPY --chown=10001:10001 app ./app
USER 10001:10001
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--log-level", "warning"]
