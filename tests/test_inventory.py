from infrashield.inventory import parse_csv, parse_txt, parse_yaml
from infrashield.store import Store

TXT = """Production Web Server
IP: 10.10.10.11
Username: ubuntu
Authentication: Password

Database Server
Host: db.internal.example
User: admin
SSH Port: 2222
Authentication: SSH Key

Kubernetes Master
IP: 10.10.10.31
User: root
Authentication: SSH Agent
"""


def test_txt_rejects_password_and_parses_rest():
    r = parse_txt(TXT)
    assert [a.id for a in r.assets] == ["database-server", "kubernetes-master"]
    assert r.assets[0].port == 2222 and r.assets[0].auth == "key"
    assert r.assets[1].auth == "agent"
    assert len(r.rejected) == 1 and "password" in r.rejected[0][1]


def test_csv_header_mapping_and_password_column_ignored():
    r = parse_csv("Server,IP Address,User,Auth,Password,Groups\nweb1,10.0.0.1,deploy,ssh key,hunter2,web;prod\n")
    a = r.assets[0]
    assert a.host == "10.0.0.1" and a.groups == ["web", "prod"]
    assert "hunter2" not in a.model_dump_json()
    assert any("password column" in w for w in r.warnings)


def test_yaml_and_bad_host_and_duplicates():
    r = parse_yaml("assets:\n- {id: a, host: 1.2.3.4}\n- {id: a, host: 1.2.3.5}\n- {id: b, host: '-oProxyCommand=x'}\n")
    assert len(r.assets) == 1 and len(r.rejected) == 1
    assert any("duplicate" in w for w in r.warnings)


def test_store_roundtrip():
    s = Store(":memory:")
    a = parse_yaml("- {id: a, host: 1.2.3.4, groups: [web]}").assets[0]
    s.upsert_asset(a)
    assert s.get_asset("a").host == "1.2.3.4"
    assert [x.id for x in s.list_assets("web")] == ["a"]
    assert s.list_assets("db") == []
