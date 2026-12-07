# Egress capture sink: DNS sinkhole + HTTP/HTTPS/CONNECT capture with a per-run CA.
FROM node:22-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl ca-certificates \
 && apt-get clean
COPY runtime/ /opt/bait/
LABEL baitlab=1
ENTRYPOINT ["node", "/opt/bait/sink.mjs"]
