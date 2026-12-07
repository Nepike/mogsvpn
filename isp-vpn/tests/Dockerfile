FROM gozargah/marzban:v0.8.4 AS marzban
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends python3 curl openssl ca-certificates nftables iproute2 nginx dnsutils python3-cryptography systemd certbot && rm -rf /var/lib/apt/lists/*
# The image's old core plays the client; the pinned core plays the server, as in production.
COPY --from=marzban /usr/local/bin/xray /usr/local/bin/xray
COPY --from=marzban /usr/local/share/xray /usr/local/share/xray
ENV XRAY_LOCATION_ASSET=/usr/local/share/xray
COPY .qa/sing-box /usr/local/bin/isp-sing-box
COPY .qa/xray /opt/isp-xray
RUN chmod 755 /usr/local/bin/isp-sing-box /opt/isp-xray/xray /opt/isp-xray/xray-core && mkdir -p /etc/isp-vpn /etc/letsencrypt/live/isp-vpn /var/log/nginx /var/lib/isp-vpn-acme \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=cloudflare-dns.com -addext subjectAltName=DNS:cloudflare-dns.com -keyout /etc/letsencrypt/live/isp-vpn/privkey.pem -out /etc/letsencrypt/live/isp-vpn/fullchain.pem \
 && cp /etc/letsencrypt/live/isp-vpn/fullchain.pem /usr/local/share/ca-certificates/isp-qa.crt && update-ca-certificates
WORKDIR /src
COPY isp_vpn.py management.py monitor.py proxies.py /src/
COPY tests /src/tests
CMD ["sleep", "infinity"]
