# Insighta Labs+ — Web Portal

> Browser-based interface for analysts and stakeholders

## Features

- GitHub OAuth login (same PKCE flow as the CLI)
- HTTP-only cookies for session management (not accessible to JavaScript)
- CSRF protection on all state-changing forms
- Profile listing with filtering and pagination
- Profile detail view
- CSV export
- Admin-only profile creation and deletion

## Local Setup

```bash
git clone https://github.com/YOUR_USERNAME/insighta-web
cd insighta-web

python -m venv venv
venv\Scripts\activate

pip install -r requirements.txt

cp .env.example .env
# Set INSIGHTA_API_URL to your backend URL

uvicorn main:app --reload --port 3000
```

Visit: http://localhost:3000

## Security

- **HTTP-only cookies**: `access_token` and `refresh_token` cookies are set with `httponly=True`, preventing JavaScript access
- **CSRF tokens**: Every mutating form embeds a per-session CSRF token validated server-side using `secrets.compare_digest`
- **Token auto-refresh**: If the access token cookie is expired, the portal silently refreshes it using the refresh token cookie before serving the page

## Deployment

Deploy to Render, Railway, or any Python-friendly host. Set `INSIGHTA_API_URL` to your live backend URL.
