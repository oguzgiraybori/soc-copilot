# SOC Copilot backend + dashboard for live runs on the VPS (R3.2, R7, R8).
# Build context: the repository root (see lab/docker-compose.yml).
#
# The Docker CLI is only used by the containment executor, and only after an analyst
# approved a proposal in the dashboard (R8.2): `docker network disconnect/connect`
# through the mounted Docker socket.
FROM docker:29-cli AS dockercli

FROM python:3.12-slim
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .
COPY config ./config

EXPOSE 8000
# 0.0.0.0 inside the container only: compose publishes the port on 127.0.0.1 of the VPS.
CMD ["soc-copilot", "serve", "--mode", "live", "--host", "0.0.0.0", "--port", "8000"]
