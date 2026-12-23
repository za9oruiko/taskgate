FROM python:3.12.13-slim-bookworm@sha256:4766d8b510c428e595d74b9cc5bbb2fae8e26316fffb4adc89908d79aacd58a2

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt ./
RUN python -m pip install --disable-pip-version-check --no-cache-dir --only-binary=:all: -r requirements.txt \
    && python -m pip check
COPY taskgate ./taskgate
COPY company ./company
COPY demo ./demo

USER 10001:10001
CMD ["python", "-m", "taskgate", "--host", "0.0.0.0"]
