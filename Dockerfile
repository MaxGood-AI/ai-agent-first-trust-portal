# syntax=docker/dockerfile:1
#
# Stages:
#   base        runtime dependencies and the unprivileged "portal" user
#   test        base + test dependencies + the full source tree; runs the unit suite
#   production  base + application code only (default target); runs as uid 10001
#
#   docker build --target test -t trust-portal:test .
#   docker build --build-arg PORTAL_VERSION=$(git rev-parse --short HEAD) -t trust-portal .

# Base images come from ECR Public (no Docker Hub rate limits in CI).
# Changing the digest refreshes the base; the build cache is reused otherwise.
FROM public.ecr.aws/docker/library/python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# OS layer: Debian security updates. Changing OS_PATCH_LEVEL refreshes the
# layer; the build cache is reused otherwise.
ARG OS_PATCH_LEVEL=2026-11-29
RUN echo "OS patch level ${OS_PATCH_LEVEL}" \
    && apt-get update \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*

# ncurses layer: ncurses 6.6 built from the GNU release source (the build
# checks its SHA-256, pinned after the release signature was verified
# against the maintainer's key in the GNU keyring)
# replaces Debian 13's ncurses packages, whose CVE-2025-69720 Debian will not
# fix. Same library names and symbol versions, so bash and Python link to it
# unchanged. It follows every apt-get step: it removes Debian's ncurses
# packages from the package database. Changing NCURSES_VERSION and
# NCURSES_SHA256 refreshes it; the build cache is reused otherwise.
ARG NCURSES_VERSION=6.6
ARG NCURSES_SHA256=355b4cbbed880b0381a04c46617b7656e362585d52e9cf84a67e2009b749ff11
LABEL security.cpe.ncurses="cpe:2.3:a:gnu:ncurses:${NCURSES_VERSION}:*:*:*:*:*:*:*"
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends gcc make libc6-dev; \
    arch="$(gcc -dumpmachine)"; \
    mkdir /tmp/nc-src /tmp/nc-root; \
    python3 -I -c "import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], sys.argv[2])" \
        "https://ftp.gnu.org/gnu/ncurses/ncurses-${NCURSES_VERSION}.tar.gz" /tmp/nc-src/ncurses.tar.gz; \
    echo "${NCURSES_SHA256}  /tmp/nc-src/ncurses.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/nc-src/ncurses.tar.gz -C /tmp/nc-src --strip-components=1; \
    cd /tmp/nc-src; \
    ./configure --prefix=/usr --libdir="/usr/lib/${arch}" \
        --with-shared --without-normal --without-debug --with-termlib=tinfo \
        --enable-widec --with-abi-version=6 --with-versioned-syms \
        --with-default-terminfo-dir=/usr/share/terminfo \
        --with-terminfo-dirs=/etc/terminfo:/lib/terminfo:/usr/share/terminfo \
        --without-ada --without-tests --without-manpages --without-cxx-binding \
        --disable-stripping; \
    make -j"$(nproc)"; \
    make install DESTDIR=/tmp/nc-root; \
    cd /; \
    apt-get purge -y --auto-remove gcc make libc6-dev; \
    rm -rf /var/lib/apt/lists/*; \
    dpkg --purge --force-depends --force-remove-essential \
        ncurses-bin ncurses-base libncursesw6 libtinfo6; \
    cp -a /tmp/nc-root/. /; \
    rm -rf /tmp/nc-src /tmp/nc-root; \
    ldconfig; \
    bash -c 'true'; \
    python3 -c "import readline, curses; curses.setupterm('xterm')"; \
    if ldd /bin/bash | grep 'not found'; then exit 1; fi

RUN groupadd --system --gid 10001 portal \
    && useradd --system --uid 10001 --gid portal --home-dir /app --no-create-home \
       --shell /usr/sbin/nologin portal

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt


FROM base AS test
COPY requirements-dev.txt .
RUN pip install -r requirements-dev.txt
COPY . .
ENV PORTAL_ENV=test
CMD ["pytest", "-q", "-p", "no:cacheprovider", "--cov=app", "--cov=cli", "--cov=collectors", "--cov-report=term"]


FROM base AS production
ARG PORTAL_VERSION=dev
ENV PORTAL_ENV=production \
    PORTAL_VERSION=${PORTAL_VERSION}

COPY alembic.ini gunicorn.conf.py entrypoint.sh ./
COPY app ./app
COPY cli ./cli
COPY collectors ./collectors
COPY migrations ./migrations
COPY policy-templates ./policy-templates
COPY templates ./templates
RUN chmod 0755 entrypoint.sh

USER 10001:10001
EXPOSE 5100

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5100/api/health', timeout=4).status == 200 else 1)"]

ENTRYPOINT ["./entrypoint.sh"]
CMD ["gunicorn", "-c", "gunicorn.conf.py", "app.wsgi:app"]
