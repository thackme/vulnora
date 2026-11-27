# Separate, offline-runtime, instrumented PHP-FPM upstream regression test.
# Build-stage network is needed for official PHP source and upstream test.
FROM debian:bookworm-slim
ARG PHP_VERSION
ARG UPSTREAM_COMMIT=e5f75febc8e5e843e298c254be11ba85d5109efe
RUN test "$PHP_VERSION" = '8.3.36' || test "$PHP_VERSION" = '8.3.37'
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    autoconf bison re2c build-essential pkg-config ca-certificates curl xz-utils \
    libxml2-dev libsqlite3-dev libpcre2-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/php
RUN curl --fail --location --silent --show-error \
    "https://www.php.net/distributions/php-${PHP_VERSION}.tar.xz" -o php.tar.xz \
    && tar -xJf php.tar.xz --strip-components=1 \
    && rm php.tar.xz
RUN ./configure --disable-all --enable-cli --enable-fpm --enable-session \
    --enable-debug --enable-address-sanitizer --without-pear \
    && make -j2
# The affected branch lacks the fixed test. Load the SAME maintainer-authored
# regression test from the recorded security-fix commit into BOTH versions.
RUN curl --fail --location --silent --show-error \
    "https://raw.githubusercontent.com/php/php-src/${UPSTREAM_COMMIT}/sapi/fpm/tests/ghsa-g3vh-838c-65v7.phpt" \
    -o sapi/fpm/tests/ghsa-g3vh-838c-65v7.phpt
WORKDIR /opt/php
CMD ["/bin/bash"]
