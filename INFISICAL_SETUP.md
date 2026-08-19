# Infisical + Resend SMTP Gateway Setup Guide

This gateway includes **built-in TLS/STARTTLS support** with auto-generated self-signed certificates.

## Gateway Configuration

The gateway automatically:
1. Generates an ephemeral self-signed TLS certificate on startup
2. Advertises STARTTLS to all SMTP clients
3. Upgrades connections to TLS after STARTTLS is requested

### Required Environment Variables

```
RESEND_API_KEY      Your Resend API key
SMTP_USER           Username for SMTP AUTH
SMTP_PASS           Password for SMTP AUTH
SMTP_LISTEN_ADDR    :2525 (SMTP with STARTTLS)
```

### Important: PORT Variable

The `PORT` variable is for Railway's HTTP health server. **DO NOT set `PORT=2525`** — this collides with the SMTP listener.
- Leave `PORT` unset and let Railway inject it (default :3000)
- Or explicitly use a different port like `PORT=3000`
- Set `SMTP_LISTEN_ADDR=:2525` for the SMTP server separately

## Infisical Configuration

Connect Infisical to this gateway with these variables:

| Variable | Value |
|----------|-------|
| `SMTP_HOST` | `resend-railway-gateway.railway.internal` |
| `SMTP_PORT` | `2525` |
| `SMTP_SECURE` | `false` (allows STARTTLS on plain connection) |
| `SMTP_TLS_REJECT_UNAUTHORIZED` | `false` (accept self-signed cert) |
| `SMTP_USERNAME` | Same as gateway `SMTP_USER` |
| `SMTP_PASSWORD` | Same as gateway `SMTP_PASS` |

## How It Works

1. Infisical connects to the gateway on port 2525 (plain connection)
2. Infisical sends `STARTTLS` command
3. Gateway upgrades to TLS using self-signed certificate
4. Infisical validates cert chain (fails on self-signed, but `SMTP_TLS_REJECT_UNAUTHORIZED=false` allows it)
5. Authentication and email delivery proceed over encrypted connection

## Deployment Checklist

- [ ] Gateway `RESEND_API_KEY` set
- [ ] Gateway `SMTP_USER` and `SMTP_PASS` set
- [ ] Gateway `SMTP_LISTEN_ADDR=:2525` set (if not using default)
- [ ] Gateway `PORT` **NOT** set to 2525
- [ ] Infisical `SMTP_TLS_REJECT_UNAUTHORIZED=false` set
- [ ] Infisical other SMTP variables match above table

