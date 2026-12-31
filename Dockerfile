# syntax=docker/dockerfile:1
ARG BASE=debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
ARG GUEST_BASE=${BASE}
FROM ${BASE} AS wallpaper
RUN apt-get update -qq && apt-get install -y --no-install-recommends librsvg2-bin
COPY src/static/sky.svg /sky.svg
RUN rsvg-convert -w 1280 -h 720 /sky.svg -o /sky.png

FROM ${GUEST_BASE} AS guest
COPY guest/build.sh /opt/c4/build.sh
ARG RELEASE
ARG KERNEL
ARG MODULE_PACKAGES
ARG DEFAULT_USER
ARG PACKAGES
ARG MODULES
RUN /bin/bash /opt/c4/build.sh
COPY --from=wallpaper /sky.png /opt/c4/sky.png
COPY guest/init guest/session guest/jwmrc guest/xorg.conf guest/pack.sh /opt/c4/
ARG TIMEZONE
ARG SCRATCH_MIB
RUN /bin/bash /opt/c4/pack.sh

FROM scratch AS image
COPY --from=guest /boot/c4/ /

FROM ${BASE} AS runtime
RUN apt-get update -qq && apt-get install -y --no-install-recommends python3-aiohttp && rm -rf /var/lib/apt/lists/*
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

FROM runtime AS cape
COPY --chmod=0644 src/catalog.py src/environments.py src/cape_report.py src/cape_live.py src/cape_worker.py ./
USER 10001:10001
CMD ["python3", "cape_worker.py"]

FROM runtime AS egress
RUN apt-get update -qq && apt-get install -y --no-install-recommends nftables && rm -rf /var/lib/apt/lists/*
COPY --chmod=0644 src/catalog.py src/environments.py src/egress.py src/worker.py ./
CMD ["python3", "egress.py"]

FROM runtime AS worker
RUN apt-get update -qq && apt-get install -y --no-install-recommends qemu-system-x86 seabios cpio && rm -rf /var/lib/apt/lists/*
COPY --chmod=0644 src/catalog.py src/environments.py src/worker.py ./
USER 10001
CMD ["python3", "worker.py"]

FROM runtime AS windows
RUN apt-get update -qq && apt-get install -y --no-install-recommends python3-boto3 openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/* && mkdir /relay && chown 10001:10001 /relay
COPY --chmod=0644 src/catalog.py src/environments.py src/worker.py src/egress.py src/windows_ec2.py src/windows.py guest/windows.ps1 ./
USER 10001:10001
CMD ["python3", "windows.py"]

FROM runtime AS desktop
RUN apt-get update -qq && apt-get install -y --no-install-recommends freerdp3-x11 tigervnc-standalone-server xkb-data \
    && rm -rf /var/lib/apt/lists/* && mkdir /relay && chown 10001:10001 /relay
COPY --chmod=0644 src/catalog.py src/environments.py src/desktop.py src/worker.py ./
USER 10001:10001
CMD ["python3", "desktop.py"]

FROM ${BASE} AS novnc
ADD --checksum=sha256:32689f18d6abe96bc6530828a6bd0b9ae33bda07c083a6575ed255b5a8f2e903 https://registry.npmjs.org/@novnc/novnc/-/novnc-1.7.0.tgz /tmp/rfb.tgz
RUN mkdir /vendor && tar xzf /tmp/rfb.tgz -C /vendor --strip-components=1
ADD --checksum=sha256:2fcef2e52af65fa5e51bdbdf5fde7ef0019d405519d18e2addc3f4593d1c6ff2 https://registry.npmjs.org/@fontsource-variable/roboto/-/roboto-6.0.1.tgz /tmp/roboto.tgz
RUN mkdir /font && tar xzf /tmp/roboto.tgz -C /font --strip-components=1 package/LICENSE package/files/roboto-latin-wght-normal.woff2

FROM runtime AS web
RUN mkdir /broker /windows-broker /cape-broker && chown 10001:10001 /broker /windows-broker /cape-broker
COPY --from=novnc /vendor/ /app/static/novnc/
COPY --from=novnc /font/ /app/static/roboto/
COPY --chown=10001:10001 src/static/ /app/static/
COPY --chmod=0644 src/catalog.py src/environments.py src/web.py src/jobs.py ./
USER 10001
CMD ["python3", "web.py"]
