# A real OpenSSH server. Not a stub, not a log-line fabricator: sentrystream's
# ssh_traffic generator makes actual TCP connections and actual SSH protocol
# auth attempts against this container, and sshd writes actual auth logs for
# them. That's the "real system" the detection pipeline is built against.
FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-server \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd

# One legitimate operator account (used by the "benign" traffic generator)
# and a couple of accounts an attacker would plausibly guess (used only as
# targets of failed/invalid-user attempts - nobody ever authenticates as
# these on the "legit" path).
RUN useradd -m -s /bin/bash opsuser \
    && echo 'opsuser:CorrectHorse7429!' | chpasswd \
    && useradd -m -s /bin/bash deploy \
    && echo 'deploy:Rel3aseTrain!!' | chpasswd \
    && useradd -m -s /bin/bash auditor \
    && echo 'auditor:QuarterlyAudit99!' | chpasswd

# Verbose logging so failed/invalid/accepted auth all land in the log with
# source IP + port + username - what the Sigma ssh brute-force rules key on.
RUN sed -i 's/#LogLevel INFO/LogLevel VERBOSE/' /etc/ssh/sshd_config \
    && sed -i 's/#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin no/' /etc/ssh/sshd_config \
    && ssh-keygen -A

EXPOSE 22
# -D: stay in foreground, -e: log to stderr instead of syslog so
# `docker logs` captures every auth line in real time.
CMD ["/usr/sbin/sshd", "-D", "-e"]
