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

# Build only for C4-hosted Linux submissions. Keep compilers and Git out of the worker.
FROM ${BASE} AS cape-build
RUN apt-get update -qq && apt-get install -y --no-install-recommends git ca-certificates python3 build-essential \
    libfuzzy-dev libmagic1 libpq-dev pkg-config cpio
WORKDIR /opt/CAPEv2
ADD --checksum=sha256:db600d1278ae358b79cad74f956e1e147a9d234303dbf67c2749bb9f0446bb66 https://files.pythonhosted.org/packages/82/2e/71128f4d8235d7d82560f0c9ab305f26880a2122e4402f464dff7aae14f1/uv-0.14.0-py3-none-manylinux2014_x86_64.manylinux_2_17_x86_64.whl /tmp/uv.zip
RUN python3 -m zipfile -e /tmp/uv.zip /tmp/uv && install /tmp/uv/*.data/scripts/uv /usr/local/bin/uv
ARG CAPE_REVISION
RUN test "${#CAPE_REVISION}" = 40 && git init -q && git fetch -q --depth 1 https://github.com/kevoreilly/CAPEv2.git "${CAPE_REVISION}" \
    && git checkout -q --detach FETCH_HEAD && test "$(git rev-parse HEAD)" = "${CAPE_REVISION}" \
    && printf '%s' "${CAPE_REVISION}" > .c4-revision && rm -rf .git
ENV UV_PYTHON_INSTALL_DIR=/opt/python UV_NO_CACHE=1 UV_CONCURRENT_BUILDS=1
RUN uv sync --frozen --no-dev --no-install-project
COPY cape_host/resultserver.patch /tmp/resultserver.patch
RUN git apply /tmp/resultserver.patch && mkdir -p data/feeds \
    && for dir in log storage; do rm -rf "$dir" && ln -s "/work/$dir" "$dir"; done \
    && cd agent && printf 'agent.py\n' | cpio -o --quiet -H newc --owner=0:0 > /opt/agent.cpio
COPY --chmod=0644 cape_host/c4live.py modules/auxiliary/c4live.py
COPY --chmod=0644 cape_host/c4.py modules/machinery/c4.py
COPY --chmod=0644 cape_host/submit.py c4_submit.py
COPY --chmod=0644 cape_host/managed/*.conf conf/
COPY cape_host/managed.patch /tmp/managed.patch
RUN git apply /tmp/managed.patch

FROM runtime AS cape-managed
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    python3-dpkt ca-certificates nftables iproute2 util-linux libmagic1 libfuzzy2 libpq5 qemu-system-x86 \
    qemu-utils ovmf swtpm genisoimage seabios file libglib2.0-0t64 tshark \
    && rm -rf /var/lib/apt/lists/* && groupadd -g 10001 cape && useradd -u 10001 -g cape -d /work cape
COPY --from=cape-build /opt/ /opt/
COPY --chmod=0644 src/catalog.py src/environments.py src/cape_report.py src/cape_live.py src/cape_worker.py \
    src/egress.py src/cape_managed.py src/cape_network.py src/cape_windows.py src/windows_images.py \
    src/cape_qmp.py src/cape_snapshots.py src/worker.py ./
COPY --chmod=0644 cape_host/__init__.py cape_host/evidence.py cape_host/server.py ./cape_host/
RUN chmod 0755 /app/cape_host && ln -s /work/index_memory.yarc /opt/CAPEv2/data/yara/index_memory.yarc \
    && setpriv --reuid=10001 --regid=10001 --clear-groups python3 -c "import cape_host.server"
CMD ["python3", "cape_network.py"]

FROM ${BASE} AS windows-builder
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
    qemu-system-x86 qemu-utils ovmf swtpm genisoimage python3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/c4/windows-build
COPY guest/windows/build/ /opt/c4/windows-build/guest/windows/build/
COPY --chmod=0644 guest/windows/c4-agent.ps1 /opt/c4/windows-build/guest/windows/c4-agent.ps1
COPY --from=cape-build /opt/CAPEv2/agent /opt/cape/agent
COPY --from=cape-build /opt/CAPEv2/analyzer/windows /opt/cape/analyzer/windows
ENV C4_CAPE_DIR=/opt/cape
CMD ["python3", "/opt/c4/windows-build/guest/windows/build/build.py", "--media", "/media", "--output", "/out", "--work", "/build-work"]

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
