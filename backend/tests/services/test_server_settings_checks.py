from app.config import settings
from app.services import server_settings_checks as checks


async def test_microsoft_without_a_tenant_is_not_a_failure(monkeypatch):
    async def no_tenant(_db):
        return None

    monkeypatch.setattr(checks, "_operator_tenant", no_tenant)
    monkeypatch.setattr(settings, "entra_mail_client_id", "id")
    monkeypatch.setattr(settings, "entra_mail_client_secret", "secret")
    monkeypatch.setattr(settings, "entra_sso_client_id", None)

    mail, sso = await checks.run("microsoft", None)

    assert mail["ok"] and mail["message"].startswith("Saved, not tested yet")
    assert not sso["ok"] and sso["message"] == "Fill in both the ID and the secret."
