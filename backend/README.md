# FireGuard Pro Backend

Enterprise Node.js, Express, PostgreSQL, and Prisma API for the FireGuard Pro frontend.

## Setup

```bash
npm install
copy .env.example .env
npm run db:up
npm run prisma:migrate
npm run prisma:seed
npm run dev
```

The API runs on `http://localhost:4000`, and Swagger docs are exposed at `http://localhost:4000/api/docs`.

## Seed Users

- Super Admin: `admin@fireguard.local` / `Admin12345!`
- Staff: `staff@fireguard.local` / `Staff12345!`

## Implemented Modules

- JWT authentication: register, login, logout, forgot/reset password, change password
- Role-based access control: `SUPER_ADMIN`, `STAFF`, `CUSTOMER`
- Customer management
- Fire extinguisher inventory with QR code generation
- Expiry monitoring with cron-based daily status refresh
- In-app/email/SMS-ready notification records
- Maintenance scheduling and history
- Dashboard metrics and status analytics
- Reports with JSON responses and CSV export via `?format=csv`
- Audit logs for auth, CRUD, reports, jobs, and admin changes
- Admin users, notification rules, and app settings
- Security middleware: Helmet, CORS, rate limiting, input validation, password hashing

## Email Notifications

Customer notifications are stored in-app and sent by email when the notification is linked to a customer.

Configure SMTP in `.env`:

```env
EMAIL_FROM="no-reply@yourdomain.com"
SMTP_HOST="smtp.example.com"
SMTP_PORT=587
SMTP_SECURE=false
SMTP_USER="smtp-user"
SMTP_PASSWORD="smtp-password"
```

If `SMTP_HOST` is empty, the backend uses Nodemailer's JSON transport for local development. That records the email send path without sending real email.
