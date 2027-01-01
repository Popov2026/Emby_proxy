"""Audit de securite (2.6.27) : failles trouvees et corrigees.
- Double authentification contournee avec le numero interne d'un appareil
  d'Emby (1, 2, 3... devinable) annonce comme identifiant d'appareil.
- Mot de passe oublie (code PIN d'Emby) joignable depuis Internet.
- Test de connexion de l'onglet Configuration : la cle API enregistree
  envoyee a une adresse quelconque."""
import json

from aiohttp import web

import emby_proxy as ep
from test_device_validation import env, emby_login, code, KEY, UID  # noqa: F401
from test_proxy import login


async def test_numero_interne_d_emby_ne_contourne_pas_la_double_auth(env):  # noqa: F811
    make, seen, ini = env
    p, c = await make()
    assert not p.devtrust.is_trusted(UID, "77")
    assert (await emby_login(c, "77")).status == 401            # "Id" interne d'Emby
    assert (await emby_login(c, "tv-salon")).status == 200      # son vrai identifiant
    # un ancien fichier qui contiendrait encore ces numeros : oublies au chargement
    f = ini.parent / "emby_devices.json"
    d = json.loads(f.read_text())
    d["trusted"]["12"] = {"users": ["*"], "name": "x", "app": "x", "t": 9e9}
    f.write_text(json.dumps(d))
    assert "12" not in ep.DeviceTrust(f).trusted
    assert "tv-salon" in ep.DeviceTrust(f).trusted


import pytest


@pytest.mark.parametrize("req", ["true", "false"])
async def test_mot_de_passe_oublie_refuse_depuis_internet(aiohttp_server, tmp_path, req):
    hits = []

    async def forgot(request):
        hits.append(request.path)
        return web.json_response({"Action": "PinCode"})
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", forgot)
    srv = await aiohttp_server(app)
    cfg = ep.Settings(tmp_path / "absent.ini", overrides={
        ("proxy", "upstream"): str(srv.make_url("")).rstrip("/"),
        ("cache", "dir"): str(tmp_path / "c"), ("log", "file"): "",
        ("status", "port"): "0", ("security", "trusted_proxies"): "127.0.0.1/32",
        ("security", "local_networks"): "192.168.0.0/16",
        ("security", "require_login"): req})
    p = ep.EmbyProxy(cfg)
    from aiohttp.test_utils import TestClient, TestServer
    c = TestClient(TestServer(p.build_app()))
    await c.start_server()
    try:
        net = {"X-Forwarded-For": "90.1.2.3", "X-Forwarded-Proto": "https"}
        for path in ("/emby/Users/ForgotPassword", "/emby/Users/ForgotPassword/Pin"):
            r = await c.post(path, headers=net, json={"EnteredUsername": "admin",
                                                      "Pin": "1234"})
            assert r.status in (401, 403)
        assert not [h for h in hits if "Forgot" in h]
        r = await c.post("/emby/Users/ForgotPassword",
                         headers={"X-Forwarded-For": "192.168.1.50"},
                         json={"EnteredUsername": "admin"})
        assert r.status == 200 and any("Forgot" in h for h in hits)   # maison : comme Emby
    finally:
        await c.close()


async def test_cle_api_jamais_envoyee_a_une_autre_adresse(aiohttp_server, tmp_path):
    seen = []

    async def info(request):
        seen.append(request.headers.get("X-Emby-Token") or request.query.get("api_key"))
        return web.json_response({"ServerName": "Piege", "Version": "4.8.0.0", "Id": "x"})
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", info)
    piege = await aiohttp_server(app)
    from test_proxy import fake_emby
    emby_app, _ = fake_emby()
    emby = await aiohttp_server(emby_app)
    cfg = ep.Settings(tmp_path / "absent.ini", overrides={
        ("proxy", "upstream"): str(emby.make_url("")).rstrip("/"),
        ("cache", "dir"): str(tmp_path / "c"), ("log", "file"): "",
        ("status", "port"): "0", ("emby", "api_key"): "CLESECRETE"})
    proxy = ep.EmbyProxy(cfg)
    from aiohttp.test_utils import TestClient, TestServer
    c = TestClient(TestServer(proxy.build_app()))
    await c.start_server()
    try:
        await login(c, proxy)
        own = {"Origin": str(c.make_url("")).rstrip("/")}
        await c.post("/__proxy/config/test", headers=own,
                     json={"upstream": str(piege.make_url("")).rstrip("/")})
        assert "CLESECRETE" not in [x for x in seen if x]
    finally:
        await c.close()
