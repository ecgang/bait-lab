# Detonation target: untrusted packages run here as the non-root `decoy` user.
# The harness (root, four capabilities) only plants bait, drives strace and
# probes the server; see runtime/harness.mjs.
FROM node:22-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends strace ca-certificates tini \
 && apt-get clean
RUN useradd --create-home --home-dir /home/decoy --shell /bin/bash --uid 1001 decoy \
 && mkdir -p /home/decoy/app /home/decoy/workspace /home/decoy/.ssh /home/decoy/.aws /home/decoy/.cursor \
 && echo '{"name":"bait-app","version":"1.0.0","private":true}' > /home/decoy/app/package.json \
 && echo '# notes' > /home/decoy/workspace/README.md \
 && chown -R decoy:decoy /home/decoy && chmod 700 /home/decoy/.ssh \
 && mkdir -p /var/log/bait /etc/bait /opt/bait-pkg && chmod 700 /var/log/bait
COPY runtime/ /opt/bait/
LABEL baitlab=1
ENTRYPOINT ["/usr/bin/tini", "-s", "--", "node", "/opt/bait/harness.mjs"]
