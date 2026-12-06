# Yusuf Live admin API

Small dependency-light Node API behind https://yusuflive.github.io/admin/.
Auth (scrypt), 3 roles, drafts, versions, audit log, backups, SSRF-safe stream test.
No secrets in this repo: configure through environment variables.

Env: DATABASE_URL, SESSION_SECRET, ALLOWED_ORIGINS, SITE_URL, ADMIN_BOOTSTRAP_USER, ADMIN_BOOTSTRAP_PASSWORD, ADMIN_BOOTSTRAP_NOCHANGE.
Start: `npm install && node server.js`
