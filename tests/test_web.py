from infrashield import engine
from infrashield.collectors import Fact
from infrashield.models import Asset, Status
from infrashield.webparse import parse_haproxy, parse_nginx

ASSET = Asset(id="t", host="1.2.3.4")

NGINX_GOOD = r'''
# configuration file /etc/nginx/nginx.conf:
user www-data;
worker_processes auto;
events { worker_connections 768; }
http {
    server_tokens off;
    keepalive_timeout 65;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_tickets off;
    limit_req_zone $binary_remote_addr zone=one:10m rate=10r/s;
    limit_conn_zone $binary_remote_addr zone=addr:10m;
    map $http_upgrade $connection_upgrade { default upgrade; '' close; }
    server {
        listen 443 ssl;
        server_name example.com;
        ssl_certificate /etc/ssl/certs/x.pem;
        ssl_certificate_key /etc/ssl/private/x.key;
        add_header Strict-Transport-Security "max-age=31536000" always;
        add_header X-Content-Type-Options nosniff;
        add_header X-Frame-Options DENY;
        location ~ \.php$ { return 404; }   # comment with ; and { inside
        location / { proxy_set_header Host ${host}; autoindex off; }
    }
}
'''
NGINX_BAD = r'''
user root;
http {
    keepalive_timeout 5m;
    ssl_protocols TLSv1 TLSv1.2;
    server {
        listen 443 ssl;
        ssl_certificate /etc/ssl/certs/x.pem;
        location /files { autoindex on; }
    }
}
'''
HAP_GOOD = '''
global
    log /dev/log local0
    chroot /var/lib/haproxy
    user haproxy
    maxconn 4000
    ssl-default-bind-options ssl-min-ver TLSv1.2
    tune.ssl.default-dh-param 2048
defaults
    log global
    timeout connect 5s
    timeout client 30s
    timeout server 30s
frontend www
    bind :80
    bind :443 ssl crt /etc/ssl/site.pem
    http-request redirect scheme https unless { ssl_fc }
    http-response set-header Strict-Transport-Security max-age=31536000
    default_backend app
listen stats
    bind 127.0.0.1:8404
    stats enable
    stats uri /stats
backend app
    server a 10.0.0.2:8080
'''
HAP_BAD = '''
global
    daemon
defaults
    mode http
frontend www
    bind :80
    bind :443 ssl crt /etc/ssl/site.pem ssl-min-ver TLSv1.0
    default_backend app
listen stats
    bind *:8404
    stats enable
    stats uri /stats
    stats auth admin:admin
backend app
    server a 10.0.0.2:8080
'''
PERMS_GOOD = "644 root root /etc/nginx/nginx.conf\n640 root haproxy /etc/haproxy/haproxy.cfg\n"


def run(nginx=None, haproxy=None, roles=None, perms=PERMS_GOOD):
    f = {"roles": Fact("".join(r + "\n" for r in (roles if roles is not None else
                                                   [x for x, c in (("nginx", nginx), ("haproxy", haproxy)) if c])), ok=True),
         "file_perms": Fact(perms, ok=True)}
    if nginx is not None:
        f["nginx_config"] = Fact(nginx, ok=True)
    if haproxy is not None:
        f["haproxy_config"] = Fact(haproxy, ok=True)
    rules = [r for r in engine.load_rules() if r.id.startswith(("NGX-", "HAP-"))]
    return {x.rule_id: x for x in engine.evaluate(ASSET, f, rules)}


def test_parse_nginx_handles_comments_quotes_vars():
    d = parse_nginx(NGINX_GOOD)
    names = {(x.name, x.ctx) for x in d}
    assert ("server_tokens", ("http",)) in names
    assert ("ssl_certificate", ("http", "server")) in names
    assert ("return", ("http", "server", "location")) in names  # comment with ; { did not break parsing
    assert ("autoindex", ("http", "server", "location")) in names
    assert next(x for x in d if x.name == "user").ctx == ()


def test_parse_haproxy_sections():
    d = parse_haproxy(HAP_GOOD)
    assert any(x.ctx == ("global", "") and x.name == "chroot" for x in d)
    assert any(x.ctx == ("frontend", "www") and x.name == "bind" and x.args[0] == ":443" for x in d)
    assert any(x.ctx == ("listen", "stats") and x.name == "stats" for x in d)


def test_nginx_good():
    out = run(nginx=NGINX_GOOD)
    assert {k: v.status for k, v in out.items() if k.startswith("NGX")} == {k: Status.PASS for k in out if k.startswith("NGX")}
    assert all(v.status == Status.NOT_APPLICABLE for k, v in out.items() if k.startswith("HAP"))


def test_nginx_bad():
    out = run(nginx=NGINX_BAD, perms="666 root root /etc/nginx/nginx.conf\n")
    for rid in ["NGX-001", "NGX-002", "NGX-003", "NGX-004", "NGX-005", "NGX-006", "NGX-007", "NGX-008", "NGX-009", "NGX-010",
                "NGX-011", "NGX-012"]:
        assert out[rid].status == Status.FAIL, rid


def test_nginx_tls_rules_not_applicable_without_tls():
    out = run(nginx="http { server { listen 80; } }")
    assert out["NGX-002"].status == Status.NOT_APPLICABLE and out["NGX-004"].status == Status.NOT_APPLICABLE
    assert out["NGX-008"].status == Status.PASS       # default worker user is not root
    assert out["NGX-001"].status == Status.FAIL       # absent means default "on"


def test_haproxy_good():
    out = run(haproxy=HAP_GOOD)
    bad = {k: v.status for k, v in out.items() if k.startswith("HAP") and v.status != Status.PASS}
    assert bad == {}, bad


def test_haproxy_bad():
    out = run(haproxy=HAP_BAD, perms="644 root root /etc/haproxy/haproxy.cfg\n")
    for rid in ["HAP-001", "HAP-002", "HAP-003", "HAP-004", "HAP-005", "HAP-006", "HAP-007", "HAP-008", "HAP-010", "HAP-011"]:
        assert out[rid].status == Status.FAIL, rid
    assert out["HAP-009"].status == Status.NOT_TESTED


def test_haproxy_tls_default_is_not_tested_not_fail():
    out = run(haproxy="frontend f\n    bind :443 ssl crt /x.pem\n")
    assert out["HAP-003"].status == Status.NOT_TESTED


def test_no_web_servers_means_not_applicable_and_failed_detection_is_error():
    out = run(roles=[])
    assert all(v.status == Status.NOT_APPLICABLE for v in out.values() if v.rule_id.startswith(("NGX", "HAP")))
    rules = [r for r in engine.load_rules() if r.id.startswith("NGX-")]
    res = engine.evaluate(ASSET, {"roles": Fact(ok=False)}, rules)
    assert all(f.status == Status.ERROR for f in res)


def test_nginx_collection_failure_is_error():
    f = {"roles": Fact("nginx\n", ok=True), "nginx_config": Fact(ok=False, error="denied"), "file_perms": Fact(PERMS_GOOD, ok=True)}
    rules = [r for r in engine.load_rules() if r.id == "NGX-001"]
    assert engine.evaluate(ASSET, f, rules)[0].status == Status.ERROR


def test_scan_only_collects_for_detected_services():
    rules = engine.load_rules()
    active = [r for r in rules if engine.applicable(r, {"nginx"}) is True]
    names = engine.needed_collectors(active)
    assert "nginx_config" in names and "haproxy_config" not in names
