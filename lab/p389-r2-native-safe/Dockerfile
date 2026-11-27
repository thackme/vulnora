# Fast, non-ASan PHP-FPM behavior regression using official versioned PHP runtime.
# Download only the test harness source, never compile PHP again.
ARG PHP_VERSION
FROM php:${PHP_VERSION}-fpm-alpine
ARG PHP_VERSION
ARG TEST_COMMIT=e5f75febc8e5e843e298c254be11ba85d5109efe
RUN apk add --no-cache curl xz tar coreutils
WORKDIR /opt/php
# The same upstream fixture and support library are used for BOTH runtime versions.
RUN curl -fLsS --retry 3 "https://www.php.net/distributions/php-8.3.37.tar.xz" -o /tmp/php-src.tar.xz \
 && tar -xJf /tmp/php-src.tar.xz --strip-components=1 \
 && rm /tmp/php-src.tar.xz \
 && curl -fLsS --retry 3 "https://raw.githubusercontent.com/php/php-src/${TEST_COMMIT}/sapi/fpm/tests/ghsa-g3vh-838c-65v7.phpt" \
    -o sapi/fpm/tests/ghsa-g3vh-838c-65v7.phpt \
 && mkdir -p sapi/cli \
 && ln -s /usr/local/bin/php sapi/cli/php \
 && ln -s /usr/local/sbin/php-fpm sapi/fpm/php-fpm \
 && chown -R www-data:www-data /opt/php
USER www-data
ENV TEST_PHP_EXECUTABLE=/opt/php/sapi/cli/php \
    TEST_PHP_FPM_EXECUTABLE=/opt/php/sapi/fpm/php-fpm \
    TEST_FPM_RUN_AS_ROOT=0
CMD ["sh"]
