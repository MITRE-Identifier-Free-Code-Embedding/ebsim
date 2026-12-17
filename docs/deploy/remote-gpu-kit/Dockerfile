FROM eclipse-temurin:21-jre-noble@sha256:4f118fe06b935715b14d033eeb156ceaf9cbd5707ef6d0d668aa9c9159f8a5ef

# Take current Noble security updates for the runtime packages at build time.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl libgomp1 libstdc++6 perl-base \
    && perl -MFcntl=O_RDONLY,O_NOFOLLOW,O_NONBLOCK,S_ISREG -e 1 \
    && rm -rf /var/lib/apt/lists/*

COPY --chmod=0755 run-remote-gpu /usr/local/bin/run-remote-gpu

USER 10001:10001
ENTRYPOINT ["/bin/sh", "/usr/local/bin/run-remote-gpu", "--container"]
