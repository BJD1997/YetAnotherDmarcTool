from app.services.dns_checks import resolver


def test_a_replaced_container_is_found_again(monkeypatch):
    clock = [1000.0]
    address = ["192.0.2.1"]
    monkeypatch.setattr(resolver, "_resolver", None)
    monkeypatch.setattr(resolver.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(resolver.socket, "gethostbyname", lambda host: address[0])
    assert resolver._get_resolver().nameservers == ["192.0.2.1"]
    address[0] = "192.0.2.2"
    assert resolver._get_resolver().nameservers == ["192.0.2.1"]
    clock[0] += 61
    assert resolver._get_resolver().nameservers == ["192.0.2.2"]
