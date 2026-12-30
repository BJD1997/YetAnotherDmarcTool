from app.services.dns_checks import resolver


def test_a_replaced_container_is_found_again(monkeypatch):
    clock = [1000.0]
    address = ["192.0.2.1"]
    monkeypatch.setattr(resolver, "_resolver", None)
    monkeypatch.setattr(resolver.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(resolver.socket, "gethostbyname", lambda host: address[0])
    monkeypatch.setattr(resolver, "_port", lambda address: 5335)
    assert resolver._get_resolver().nameservers == ["192.0.2.1"]
    address[0] = "192.0.2.2"
    assert resolver._get_resolver().nameservers == ["192.0.2.1"]
    clock[0] += 61
    assert resolver._get_resolver().nameservers == ["192.0.2.2"]


def test_port_5335_when_the_resolver_listens_there_else_53(monkeypatch):
    import socket

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    monkeypatch.setattr(resolver, "_PORT", listener.getsockname()[1])
    assert resolver._port("127.0.0.1") == listener.getsockname()[1]
    listener.close()
    assert resolver._port("127.0.0.1") == 53
