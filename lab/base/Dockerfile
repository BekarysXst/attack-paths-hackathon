FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server \
    iproute2 \
    curl \
    procps \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY lab/agent/requirements.txt /tmp/agent-requirements.txt
RUN pip install --no-cache-dir -r /tmp/agent-requirements.txt \
    && rm -f /tmp/agent-requirements.txt

RUN useradd -m -s /bin/bash ops \
    && usermod -p '*' ops \
    && mkdir -p /etc/lab-keys /etc/lab-keys/backups /home/ops/.ssh /root/.ssh /var/run/sshd /var/lib/lab-state /etc/lab-node /app/config \
    && chown -R ops:ops /home/ops/.ssh \
    && chmod 700 /home/ops/.ssh /root/.ssh \
    && chmod 755 /var/run/sshd /etc/lab-keys /etc/lab-keys/backups /var/lib/lab-state /etc/lab-node

COPY config/inventory.yaml /app/config/inventory.yaml
COPY lab/agent/agent.py /usr/local/bin/lab-agent.py
COPY lab/base/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY lab/base/lab-remediate.sh /usr/local/bin/lab-remediate.sh
COPY lab/base/lab-weakness.sh /usr/local/bin/lab-weakness.sh
COPY lab/base/lab-config.py /usr/local/bin/lab-config.py

RUN chmod 755 /usr/local/bin/lab-agent.py /usr/local/bin/entrypoint.sh /usr/local/bin/lab-remediate.sh /usr/local/bin/lab-weakness.sh /usr/local/bin/lab-config.py

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
