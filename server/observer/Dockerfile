FROM python:3.12-slim AS runtime
# Use Debian's Python with the distribution's numerical libraries.
ENV OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1 PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 HOME=/tmp LC_ALL=C.UTF-8
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
 && apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    python3-sklearn python3-pil poppler-utils tesseract-ocr tesseract-ocr-por \
    tesseract-ocr-eng zbar-tools libpsl5t64 php-cli \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
USER 5000:5000
ENTRYPOINT ["/usr/bin/python3","-B"]
FROM runtime AS tests
USER root
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    python3-qrcode fonts-dejavu-core && rm -rf /var/lib/apt/lists/*
USER 5000:5000
