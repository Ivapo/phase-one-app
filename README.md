# Full-Stack Auth Starter

A production-ready JWT authentication starter with a Rust backend and React frontend. Use this as a foundation for any web app that needs user accounts.

## What's Included

- **User registration** with email, username, and password
- **Login** with JWT token generation (7-day expiry)
- **Protected routes** on both backend and frontend
- **Session persistence** - users stay logged in across page refreshes
- **Secure password hashing** with bcrypt (cost 12)

## Tech Stack

| Layer | Technology |
|-------|------------|
| Backend | Rust, Axum 0.8 |
| Database | PostgreSQL 16, SQLx 0.8 |
| Auth | JWT (HS256), bcrypt |
| Frontend | React 19, TypeScript, Vite 7 |
| State | Zustand 5 |
| Styling | TailwindCSS 4 |
| Package Manager | Bun |

## Quick Start

```bash
# Start everything with Docker
docker-compose up

# Frontend: http://localhost:5173
# Backend:  http://localhost:8000
# Postgres: localhost:5432
```

## API Endpoints

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| POST | `/auth/register` | Create new account | No |
| POST | `/auth/login` | Login, get JWT | No |
| GET | `/auth/me` | Get current user | Yes |
| POST | `/auth/logout` | Logout | No |
| GET | `/health` | Health check | No |

## Project Structure

```
├── backend/
│   ├── src/
│   │   ├── routes/auth.rs       # Auth HTTP handlers
│   │   ├── services/auth_service.rs  # Auth logic, JWT, bcrypt
│   │   ├── middleware/auth.rs   # JWT extractor for protected routes
│   │   ├── models/user.rs       # User types and DTOs
│   │   ├── db/users.rs          # User database queries
│   │   ├── config.rs            # Environment config
│   │   └── main.rs              # Server setup
│   └── migrations/              # SQL migrations
│
├── frontend/
│   ├── src/
│   │   ├── api/auth.ts          # Auth API calls
│   │   ├── api/client.ts        # Axios with token interceptor
│   │   ├── store/authStore.ts   # Auth state (Zustand)
│   │   ├── hooks/useAuth.ts     # Auth hook
│   │   ├── pages/Home.tsx       # Login/Register form
│   │   └── App.tsx              # Routes, auth check
│   └── package.json
│
├── docker/
│   ├── Dockerfile.backend
│   └── Dockerfile.frontend
│
└── docker-compose.yml
```

## Environment Variables

**Backend** (`backend/.env`):
```env
DATABASE_URL=postgresql://postgres:postgres@localhost:5432/app_db
JWT_SECRET=your-secret-key-change-in-production
SERVER_HOST=0.0.0.0
SERVER_PORT=8000
```

**Frontend** (`frontend/.env`):
```env
VITE_API_BASE_URL=http://localhost:8000
```

## Local Development (without Docker)

**Backend:**
```bash
cd backend
cp .env.example .env
# Edit .env with your Postgres credentials
cargo run
```

**Frontend:**
```bash
cd frontend
cp .env.example .env
bun install
bun run dev
```

## Adding Protected Routes

**Backend** - use the `AuthUser` extractor:
```rust
use crate::middleware::auth::AuthUser;

async fn protected_handler(auth: AuthUser) -> impl IntoResponse {
    // auth.user contains the authenticated user
    Json(json!({ "user_id": auth.user.id }))
}
```

**Frontend** - check `isAuthenticated` in the auth store:
```tsx
const { isAuthenticated, user } = useAuthStore()

if (!isAuthenticated) {
  return <Navigate to="/" />
}
```

## Database Schema

```sql
-- Users
CREATE TABLE users (
    id UUID PRIMARY KEY,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    username VARCHAR(100) UNIQUE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE,
    updated_at TIMESTAMP WITH TIME ZONE
);

-- Sessions (for token tracking)
CREATE TABLE sessions (
    id UUID PRIMARY KEY,
    user_id UUID REFERENCES users(id),
    token_hash VARCHAR(255) UNIQUE NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE
);
```

## License

MIT
