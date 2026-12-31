# smtp-scan-drop

Lightweight LAN-only SMTP server that accepts incoming emails from legacy
network scanners (e.g. Canon, Brother, HP without SMBv2/v3 support) and saves
attachments directly into a folder.

## Container Image

`ghcr.io/<github-user>/smtp-scan-drop:1.0.0`

## Environment Variables

- `OUTPUT_DIR` – Target directory inside the container (default: `/scans`)
- `ALLOWED_IPS` – Optional comma-separated list of allowed scanner IPs

## Scanner Settings

- **SMTP Server:** Host IP running the container
- **Port:** Mapped host port (container listens on `8025`)
- **TLS / SSL & SMTP Auth:** Disabled
- **From / To address:** Any syntactically valid dummy address (e.g. `scanner@local.lan`)

## Docker Installation

### Docker Compose

```yaml
services:
  smtp-scan-drop:
    image: ghcr.io/mikeduhm/smtp-scan-drop:1.0.1
    container_name: smtp-scan-drop
    restart: unless-stopped
    user: "1000:1000"
    environment:
      - TZ=Europe/Berlin
      - OUTPUT_DIR=/scans
      - ALLOWED_IPS=192.168.178.50
    ports:
      - "2525:8025"
    volumes:
      - /path/to/scans:/scans
```

### Docker CLI

```bash
docker run -d \
  --name smtp-scan-drop \
  --restart unless-stopped \
  -u 1000:1000 \
  -e TZ=Europe/Berlin \
  -e OUTPUT_DIR=/scans \
  -e ALLOWED_IPS=192.168.178.50 \
  -p 2525:8025 \
  -v /path/to/scans:/scans \
  ghcr.io/mikeduhm/smtp-scan-drop:1.0.1
```

