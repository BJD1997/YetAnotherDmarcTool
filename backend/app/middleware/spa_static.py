from pathlib import Path

from fastapi import HTTPException, Request, status
from fastapi.responses import FileResponse, RedirectResponse, Response

from app.services.auth.signed_in import signed_in

# no-store: the JS/CSS under /assets/ and /app-assets/ are content-hashed per build and fine to cache hard, but everything
# served through here — index.html, LICENSE, robots.txt — isn't, and
# Starlette's FileResponse sets no Cache-Control by default, leaving
# browsers to apply their own heuristic caching. That's exactly what
# made the mta-sts hostname fix look "flaky" live: a browser that had
# cached the SPA shell from before restrict_mta_sts_hostname existed
# kept serving it back across refreshes, even though the server was
# already answering consistently.
NO_STORE = {"Cache-Control": "no-store"}


PRIVATE_ASSET = {"Cache-Control": "private, max-age=31536000, immutable"}


def _is_sign_in_page(path: str) -> bool:
    return path in ("login", "set-password", "admin/login", "admin/set-password") or path.startswith("login/")


def _file_in(root: Path, path: str) -> Path | None:
    # Contain to the root: resolve() collapses any `..`/encoded traversal and
    # symlinks, and is_relative_to() rejects anything that escaped it.
    # Without this, FileResponse will happily read /etc/passwd.
    root = root.resolve()
    candidate = (root / path).resolve()
    return candidate if path and candidate.is_file() and candidate.is_relative_to(root) else None


def make_serve_spa(static_dir: Path, app_dir: Path):
    """The sign-in pages and public files (LICENSE, robots.txt). Every other
    address is the app: only with a session, otherwise the sign-in page."""

    async def serve_spa(full_path: str, request: Request) -> Response:
        public_file = _file_in(static_dir, full_path)
        if public_file:
            return FileResponse(public_file, headers=NO_STORE)
        path = full_path.strip("/")
        if _is_sign_in_page(path):
            return FileResponse(static_dir / "index.html", headers=NO_STORE)
        if await signed_in(request):
            return FileResponse(app_dir / "app.html", headers=NO_STORE)
        to = "/admin/login" if path == "admin" or path.startswith("admin/") else "/login"
        return RedirectResponse(to, status_code=302, headers=NO_STORE)

    return serve_spa


def make_serve_app_asset(app_dir: Path):
    async def serve_app_asset(path: str, request: Request) -> FileResponse:
        asset = _file_in(app_dir / "app-assets", path) if await signed_in(request) else None
        if asset is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND)
        return FileResponse(asset, headers=PRIVATE_ASSET)

    return serve_app_asset
