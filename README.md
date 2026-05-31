# FireGuard Pro

Full stack enterprise fire extinguisher management system.

## Apps

- `fireguard`: Next.js frontend console
- `backend`: Node.js, Express, Prisma, PostgreSQL API

## Run Locally

Start PostgreSQL from `backend/docker-compose.yml` if Docker is installed:

```bash
cd backend
npm run db:up
npm run prisma:migrate
npm run prisma:seed
npm run dev
```

Start the frontend:

```bash
cd fireguard
npm run dev
```

Open `http://localhost:3000`.

Seed login:

- `admin@fireguard.local` / `Admin12345!`

## API Docs

After the backend is running, Swagger is available at:

```text
http://localhost:4000/api/docs
```
