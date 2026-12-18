# Production readiness checklist

- [ ] Create PostgreSQL database and use pooled `DATABASE_URL`.
- [ ] Set unique `JWT_SECRET`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`, `NODE_ENV=production` in Vercel.
- [ ] Deploy and verify `/api/health` reports database connected.
- [ ] Verify registration, login, logout, submission ownership and admin-only endpoints.
- [ ] Test Admin review flow using test data.
- [ ] Configure custom domain and HTTPS.
- [ ] Add email verification, password reset and admin MFA.
- [ ] Add robust CSRF/origin validation for final domain topology.
- [ ] Configure database backups and test restore.
- [ ] Publish privacy, terms, refund/dispute and support pages.
- [ ] Complete independent security review before live payments.
- [ ] Keep payout records clearly labeled as bookkeeping unless an approved payment API actually transfers funds.
