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


async def test_outgoing_addresses_are_what_cloudflare_sees(monkeypatch):
    answers = iter(["203.0.113.9", "203.0.113.7", None] * 20)

    async def seen_from(local_address):
        return next(answers) if local_address == "0.0.0.0" else None

    monkeypatch.setattr(checks, "_seen_from", seen_from)
    assert await checks.outbound_addresses() == ["203.0.113.7", "203.0.113.9"]
