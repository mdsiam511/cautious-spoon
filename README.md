# TaskBazar — Vercel + PostgreSQL

Bengali-first service/submission marketplace. This edition replaces SQLite with PostgreSQL and is structured for Vercel Functions.

## Features
- Responsive Bengali homepage
- User registration/login with bcrypt password hashes
- HttpOnly session cookie and rate limits
- User submissions and submission history
- Admin review, status, offer price and notes
- Audit log and manual payout bookkeeping
- PostgreSQL schema auto-created on first API request
- Admin account bootstrapped from environment variables if the email does not already exist

## Before deploying
You need:
1. A Vercel account connected to your GitHub repository.
2. A PostgreSQL database such as Neon (use its pooled connection string).
3. A unique `JWT_SECRET` of at least 32 characters.
4. An admin email and strong password (at least 12 characters).

## Deploy
1. Create a Neon PostgreSQL project and copy its pooled connection string.
2. Push this project to a GitHub repository.
3. Import that repository in Vercel. Framework preset: Other; Root Directory: `./`.
4. In Vercel → Project → Settings → Environment Variables, add:
   - `DATABASE_URL` = Neon pooled connection string
   - `JWT_SECRET` = unique random secret (32+ characters)
   - `ADMIN_EMAIL` = admin email you control
   - `ADMIN_PASSWORD` = unique strong admin password (12+ characters)
   - `NODE_ENV` = `production`
5. Apply variables to Production (and Preview only if you intend to use test data there), then redeploy.
6. Open `https://YOUR-DOMAIN/api/health`. Expected response includes `ok: true` and `database: "connected"`.
7. Open the website root, register a normal test user, and test submission. Log in with the configured admin email/password to review it.

The database tables are created automatically on the first API request. The initial admin is inserted only if `ADMIN_EMAIL` does not already exist. Changing `ADMIN_PASSWORD` later does not reset an existing admin password; use a proper password reset/admin management flow before production.

## Local preview
1. Copy `.env.example` to `.env` and fill in a real PostgreSQL `DATABASE_URL`, `JWT_SECRET`, `ADMIN_EMAIL`, `ADMIN_PASSWORD`.
2. Run `npm install`.
3. Run `npm run dev` (Vercel CLI) or `npm start`.
4. Visit `http://localhost:3000`.

## Important limitations / safety
- This is a deployable starter, not a security-audited financial platform.
- Payout records are bookkeeping only; they do not send money. No bKash, Nagad, bank or wallet API is integrated.
- Do not list, collect, sell or transfer personal accounts, passwords, cookies, OTPs, recovery codes or identity credentials. Only lawful services and digital assets whose transfer is permitted by their provider are allowed.
- Before accepting real customers or money, add email verification, password reset, admin MFA, CSRF/origin protections suitable for your domain setup, backups/restore tests, monitoring, privacy/terms/refund policies and independent security review.
- Payment, contracts, business registration and financial workflows require an authorized adult/business operator and compliance with local law and payment-provider terms.
