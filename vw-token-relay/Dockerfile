ARG BUILD_FROM
FROM ${BUILD_FROM}

# Install system dependencies (Debian-based)
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    python3-pip \
    python3-venv \
    adb \
    fastboot \
    jq \
    socat \
    nodejs \
    npm \
    && python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir \
        frida==17.32.2 \
        frida-tools==14.13.2 \
        paho-mqtt \
        PyJWT \
        cryptography \
        Pillow \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Copy Frida agent (v3.8: zero-detach multi-SSL + .data.rel.ro GMS Conscrypt JNI)
# Java bridge removed due to SIGSEGV in art::FindFieldJNI on Android 16.
# No frida-compile needed: agent has no npm imports.
COPY frida-agent/agent.js /opt/compiled_agent.js

# Force layer invalidation — change this string to bust Docker cache
RUN echo "force-rebuild-20261228-v1.62.4-rodata-conscrypt-zero-detach" > /tmp/.build_marker

# Pass add-on version into the image so the relay can log it.
ARG BUILD_VERSION
ENV RELAY_VERSION=${BUILD_VERSION}

# Copy relay script and entrypoint
COPY rootfs /

RUN chmod +x /opt/entrypoint.sh /opt/update_pif.sh

ENTRYPOINT ["/opt/entrypoint.sh"]
