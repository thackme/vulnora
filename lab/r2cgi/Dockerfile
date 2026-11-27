# Local-only PHP-CGI assessment fixture. Not a vulnerable-CVE reproduction.
FROM debian:bookworm-slim
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends lighttpd php-cgi ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/lighttpd /var/cache/lighttpd /var/log/lighttpd /var/lib/php/sessions \
    && chmod 1777 /var/lib/php/sessions
COPY lighttpd.conf /etc/lighttpd/lighttpd.conf
COPY app/ /var/www/html/
EXPOSE 8080
CMD ["lighttpd", "-D", "-f", "/etc/lighttpd/lighttpd.conf"]
