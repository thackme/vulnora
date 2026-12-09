# Intentionally vulnerable teaching lab for Vulnora R2 (command execution).
# Authorized, loopback-only use. Do NOT publish or expose this container.
FROM php:8.3-cli

WORKDIR /lab
COPY index.php command-vulnerable.php command-secure.php /lab/

# Bind to all interfaces INSIDE the container only; compose maps it to
# 127.0.0.1 on the host so it is never reachable off the local machine.
EXPOSE 8080
CMD ["php", "-S", "0.0.0.0:8080", "-t", "/lab"]
