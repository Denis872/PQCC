# ops/hosting/

Static hosting for the landing page on `pqcc.net`.

| File | Purpose |
|---|---|
| `nginx-pqcc.conf` | two listeners: plain HTTP for ACME challenges and a redirect, TLS on loopback port 9443 with a Let's Encrypt certificate |
| `pqcc-selfsteal.service` | systemd oneshot that redirects the server's own outbound traffic to the site address into the local TLS listener |

## Install

```bash
# site files
rsync -a site/ /var/www/pqcc.net/

# nginx
cp ops/hosting/nginx-pqcc.conf /etc/nginx/sites-available/pqcc.conf
ln -s /etc/nginx/sites-available/pqcc.conf /etc/nginx/sites-enabled/pqcc.conf
nginx -t && systemctl reload nginx

# certificate
certbot certonly --webroot -w /var/www/letsencrypt -d pqcc.net -d www.pqcc.net

# loopback redirect
cp ops/hosting/pqcc-selfsteal.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now pqcc-selfsteal.service
```

## Notes

- The configuration assumes a TLS terminator in front of port 9443; the loopback
  listener is not exposed publicly.
- The address in the systemd unit is a placeholder for the host's own public IP.
  Replace it before installing, and keep the real address out of the public
  repository if the host is not meant to be discoverable.
- Cache policy: `index.html` is never cached, hashed assets under `/assets/` are
  immutable for a year, styles and scripts for an hour.
