# Hardened Multi-Stage Container for QUANT PQC Platform
# Uses pinned liboqs 0.16.0, non-root execution, minimal runtime libraries, and read-only FS compatibility.

FROM python:3.11-slim-bookworm AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    ninja-build \
    git \
    libssl-dev \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Build and install pinned liboqs 0.16.0 C shared library
RUN git clone --branch 0.16.0 --depth 1 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs && \
    cmake -S /tmp/liboqs -B /tmp/liboqs/build -GNinja \
      -DBUILD_SHARED_LIBS=ON \
      -DOQS_USE_OPENSSL=ON \
      -DCMAKE_INSTALL_PREFIX=/usr/local && \
    cmake --build /tmp/liboqs/build && \
    cmake --install /tmp/liboqs/build && \
    rm -rf /tmp/liboqs

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r /tmp/requirements.txt

# --- Final Runtime Stage ---
FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    LD_LIBRARY_PATH="/usr/local/lib" \
    FLASK_ENV=production \
    FLASK_DEBUG=false \
    SECURITY_POLICY=STRICT_PQC \
    ALLOW_LEGACY_DEMO=false \
    SESSION_COOKIE_SAMESITE=Strict \
    ALLOW_PYTHON_ASCON_FALLBACK=false \
    PORT=5000

RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/local/lib/liboqs* /usr/local/lib/
COPY --from=builder /usr/local/include/oqs /usr/local/include/oqs
COPY --from=builder /opt/venv /opt/venv
RUN ldconfig

# Create unprivileged service account with no login shell
RUN groupadd --system quant && \
    useradd --system --gid quant --create-home --home-dir /home/quant --shell /usr/sbin/nologin quant

WORKDIR /app
COPY --chown=quant:quant . /app

# Create writable mount targets so container can run with `--read-only --tmpfs /tmp`
RUN mkdir -p /app/instance /app/logs && chown -R quant:quant /app/instance /app/logs

USER quant

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/api/crypto/attestation', timeout=3)" || exit 1

# Run behind TLS reverse proxy; pass SECRET_KEY, QUANT_KMS_MASTER_KEY, REDIS_URL, ALLOWED_ORIGINS at runtime.
# Recommended docker run flags: --read-only --tmpfs /tmp:noexec,nosuid,size=64m --cap-drop=ALL --security-opt=no-new-privileges
CMD ["python", "wsgi.py"]
