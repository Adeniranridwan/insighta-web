import os
import secrets
import httpx
from dotenv import load_dotenv

load_dotenv()

from fastapi import FastAPI, Request, Cookie, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

API_BASE     = os.getenv("INSIGHTA_API_URL", "https://insighta-backend.onrender.com")
SECRET_KEY   = os.getenv("SESSION_SECRET", secrets.token_hex(32))
FRONTEND_URL = os.getenv("FRONTEND_URL", "http://localhost:3000")

app = FastAPI(title="Insighta Web Portal")

app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY, https_only=False)
app.mount("/static", StaticFiles(directory="static"), name="static")

templates = Jinja2Templates(directory="templates")

API_HEADERS = {"X-API-Version": "1"}


# ── helpers ───────────────────────────────────────────────────────────────────

def _get_tokens(request: Request) -> tuple[str | None, str | None]:
    access  = request.cookies.get("access_token")
    refresh = request.cookies.get("refresh_token")
    return access, refresh


def _is_expired(token: str) -> bool:
    import base64, json, time
    try:
        parts  = token.split(".")
        padded = parts[1] + "=" * (4 - len(parts[1]) % 4)
        data   = json.loads(base64.urlsafe_b64decode(padded))
        return data.get("exp", 0) < time.time() + 10
    except Exception:
        return True


async def _refresh_tokens(refresh_token: str) -> dict | None:
    async with httpx.AsyncClient() as client:
        resp = await client.post(
            f"{API_BASE}/auth/refresh",
            json={"refresh_token": refresh_token},
            timeout=10,
        )
    if resp.status_code == 200:
        return resp.json()
    return None


async def _get_valid_access(request: Request, response: Response) -> str | None:
    access, refresh = _get_tokens(request)
    if not access and not refresh:
        return None
    if access and not _is_expired(access):
        return access
    if refresh:
        data = await _refresh_tokens(refresh)
        if data:
            response.set_cookie("access_token",  data["access_token"],  httponly=True, samesite="lax", max_age=180)
            response.set_cookie("refresh_token", data["refresh_token"], httponly=True, samesite="lax", max_age=300)
            return data["access_token"]
    return None


def _csrf_token(request: Request) -> str:
    if "csrf_token" not in request.session:
        request.session["csrf_token"] = secrets.token_hex(32)
    return request.session["csrf_token"]


def _verify_csrf(request: Request, token: str):
    expected = request.session.get("csrf_token")
    if not expected or not secrets.compare_digest(expected, token):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")


# ── pages ─────────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    response = Response()
    token    = await _get_valid_access(request, response)
    if token:
        return RedirectResponse("/dashboard")
    return templates.TemplateResponse("login.html", {"request": request})


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request})


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(
    request: Request,
    page: int = 1,
    limit: int = 10,
    gender: str = "",
    age_group: str = "",
    country_id: str = "",
):
    resp_obj = Response()
    token    = await _get_valid_access(request, resp_obj)
    if not token:
        return RedirectResponse("/login")

    headers = {**API_HEADERS, "Authorization": f"Bearer {token}"}
    params  = {"page": page, "limit": limit}
    if gender:     params["gender"]     = gender
    if age_group:  params["age_group"]  = age_group
    if country_id: params["country_id"] = country_id.upper()

    async with httpx.AsyncClient() as client:
        r    = await client.get(f"{API_BASE}/api/profiles", headers=headers, params=params, timeout=15)
        me_r = await client.get(f"{API_BASE}/auth/me",       headers=headers, timeout=10)

    profiles = []
    meta     = {}
    if r.status_code == 200:
        body     = r.json()
        profiles = body.get("data", [])
        meta     = {k: body[k] for k in ("page", "limit", "total", "total_pages", "links") if k in body}

    user = me_r.json().get("data", {}) if me_r.status_code == 200 else {}

    csrf = _csrf_token(request)
    return templates.TemplateResponse("dashboard.html", {
        "request":    request,
        "profiles":   profiles,
        "meta":       meta,
        "user":       user,
        "csrf_token": csrf,
        "filters":    {"gender": gender, "age_group": age_group, "country_id": country_id},
    })


@app.get("/profile/{profile_id}", response_class=HTMLResponse)
async def profile_detail(request: Request, profile_id: str):
    resp_obj = Response()
    token    = await _get_valid_access(request, resp_obj)
    if not token:
        return RedirectResponse("/login")

    headers = {**API_HEADERS, "Authorization": f"Bearer {token}"}

    async with httpx.AsyncClient() as client:
        r = await client.get(f"{API_BASE}/api/profiles/{profile_id}", headers=headers, timeout=10)

    if r.status_code == 404:
        return templates.TemplateResponse("404.html", {"request": request}, status_code=404)

    profile = r.json().get("data", {})
    return templates.TemplateResponse("profile.html", {"request": request, "profile": profile})


@app.post("/profile/{profile_id}/delete")
async def delete_profile_web(request: Request, profile_id: str, csrf_token: str = Form(...)):
    _verify_csrf(request, csrf_token)

    resp_obj = Response()
    token    = await _get_valid_access(request, resp_obj)
    if not token:
        return RedirectResponse("/login", status_code=303)

    headers = {**API_HEADERS, "Authorization": f"Bearer {token}"}

    async with httpx.AsyncClient() as client:
        await client.delete(f"{API_BASE}/api/profiles/{profile_id}", headers=headers, timeout=10)

    return RedirectResponse("/dashboard", status_code=303)


@app.get("/logout")
async def logout_web(request: Request):
    _, refresh = _get_tokens(request)
    if refresh:
        async with httpx.AsyncClient() as client:
            await client.post(f"{API_BASE}/auth/logout", json={"refresh_token": refresh}, timeout=10)

    response = RedirectResponse("/login")
    response.delete_cookie("access_token")
    response.delete_cookie("refresh_token")
    request.session.clear()
    return response


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/export")
async def export_csv(
    request: Request,
    gender: str = "",
    age_group: str = "",
    country_id: str = "",
):
    from fastapi.responses import StreamingResponse
    resp_obj = Response()
    token    = await _get_valid_access(request, resp_obj)
    if not token:
        return RedirectResponse("/login")

    headers = {**API_HEADERS, "Authorization": f"Bearer {token}"}
    params  = {"format": "csv"}
    if gender:     params["gender"]     = gender
    if age_group:  params["age_group"]  = age_group
    if country_id: params["country_id"] = country_id.upper()

    async with httpx.AsyncClient() as client:
        r = await client.get(
            f"{API_BASE}/api/profiles/export",
            headers=headers,
            params=params,
            timeout=30,
        )

    if r.status_code != 200:
        return Response(content="Export failed", status_code=500)

    cd = r.headers.get("content-disposition", 'attachment; filename="profiles.csv"')
    return StreamingResponse(
        iter([r.content]),
        media_type="text/csv",
        headers={"Content-Disposition": cd},
    )
