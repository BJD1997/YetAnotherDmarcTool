from fastapi import Request

from app.config import settings
from app.db import session as db_session
from app.services.auth import session_manager


async def signed_in(request: Request) -> bool:
    """Whether the browser holds a live session, of either kind. Only for
    what any signed-in person may see, such as the app's own files; data
    goes through get_current_user."""
    user_token = request.cookies.get(settings.session_cookie_name)
    admin_token = request.cookies.get(settings.platform_admin_session_cookie_name)
    if not user_token and not admin_token:
        return False
    async with db_session.async_session_factory() as db:
        found = bool(user_token and await session_manager.get_active_user_session(db, user_token)) or bool(
            admin_token and await session_manager.get_active_platform_admin_session(db, admin_token)
        )
        # Loading a file doesn't keep a session alive.
        await db.rollback()
    return found
