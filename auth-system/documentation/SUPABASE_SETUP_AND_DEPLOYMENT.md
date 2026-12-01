# LockMaster — Supabase Authentication Setup & Deployment Guide

This guide covers configuring Supabase Auth, email verification, password reset, Row Level Security (RLS), custom SMTP, and production deployment for LockMaster.

---

## 1. Create a Supabase Project & Get API Keys

1. Go to [Supabase Dashboard](https://supabase.com/dashboard) and create a new project.
2. Navigate to **Project Settings → Data API / API Keys**.
3. Copy:
   - **Project URL** (`https://<project-ref>.supabase.co`) → `VITE_SUPABASE_URL`
   - **Publishable / anon key** → `VITE_SUPABASE_ANON_KEY`
4. **Security Rule:** Never place the `service_role` key in `frontend/.env.local` or any frontend code.

---

## 2. Database Schema & Row Level Security (RLS)

1. Open **SQL Editor** in your Supabase Dashboard.
2. Copy and run the contents of `auth-system/database/supabase_schema.sql`.
3. Verify in **Authentication → Policies / Table Editor** that `public.profiles` has RLS enabled with policies restricting `SELECT`, `INSERT`, and `UPDATE` to `auth.uid() = id`.

---

## 3. Enable Email Confirmation & Redirect URLs

1. Go to **Authentication → Providers → Email**:
   - Enable **Email** provider.
   - Ensure **Confirm email** is **ON** (do not auto-confirm unverified accounts).
2. Go to **Authentication → URL Configuration**:
   - **Site URL**:
     - Local development: `http://localhost:5173`
     - Production: `https://your-production-domain.com`
   - **Redirect URLs** (add all):
     - `http://localhost:5173/auth/callback`
     - `http://localhost:5173/reset-password`
     - `https://your-production-domain.com/auth/callback`
     - `https://your-production-domain.com/reset-password`

---

## 3B. Google OAuth Configuration (Localhost & Production)

1. In [Google Cloud Console](https://console.cloud.google.com/apis/credentials):
   - Create an **OAuth 2.0 Client ID** (Web application).
   - **Authorized JavaScript origins**:
     - `http://localhost:5173`
     - `https://your-production-domain.com` (for production)
   - **Authorized redirect URIs**:
     - `https://<your-project-ref>.supabase.co/auth/v1/callback`
     *(Note: Google redirects to Supabase first, and Supabase then redirects to `http://localhost:5173/auth/callback`.)*
2. In **Supabase Dashboard → Authentication → Providers → Google**:
   - Enable **Google**.
   - Paste your **Client ID** and **Client Secret** from Google Cloud Console and save.

---

## 4. Email Templates (Verification & Password Reset)

Go to **Authentication → Email Templates**:

### Confirm Signup (Verification Link)
- Subject: `Verify your LockMaster account`
- Ensure the template uses the clickable `{{ .ConfirmationURL }}` link (not an OTP code).

### Reset Password
- Subject: `Reset your LockMaster password`
- Ensure the template uses `{{ .ConfirmationURL }}`.

---

## 5. Custom SMTP Configuration (Required for Reliable Production Email)

Supabase's built-in email service is strictly rate-limited for testing only. For reliable verification and password-reset emails:

1. Go to **Project Settings → Authentication → SMTP Settings**.
2. Toggle **Enable Custom SMTP** to **ON**.
3. Enter your provider details (e.g., Resend, SendGrid, Postmark, or Gmail App Password):
   - **Sender email**: `noreply@your-domain.com` (or your Gmail address)
   - **Sender name**: `LockMaster`
   - **Host**: e.g. `smtp.resend.com` or `smtp.gmail.com`
   - **Port**: `465` (SSL) or `587` (TLS)
   - **Username**: your SMTP username (e.g. `resend` or your Gmail address)
   - **Password**: your SMTP API key or Gmail App Password (never commit this to Git!)

---

## 6. Environment Variables

Create `frontend/.env.local` for local development (never commit `.env.local`):

```env
VITE_SUPABASE_URL=https://your-project-id.supabase.co
VITE_SUPABASE_ANON_KEY=your-supabase-anon-key
VITE_APP_URL=http://localhost:5173
VITE_DEMO_MODE=false
```

- Set `VITE_DEMO_MODE=false` to use live Supabase Auth.
- Set `VITE_DEMO_MODE=true` only for offline UI demonstration.

---

## 7. Production Deployment

1. Deploy `frontend/` to Vercel, Netlify, or your static host (`npm run build` outputs to `frontend/dist`).
2. Set the same environment variables in your hosting provider's dashboard, updating `VITE_APP_URL` to your production HTTPS domain (e.g. `https://lockmaster.yourdomain.com`).
3. Update Supabase **Site URL** and **Redirect URLs** to include your production domain.
4. Keep the Spring Boot `backend/` deployed separately if using encrypted file storage APIs, and configure reverse-proxy `/api` routing to it.
