"""Appli Emby Proxy (client lourd) : double authentification en JSON (QR code
a la premiere connexion, code ensuite) et etat du compte (quota...)."""
import re

from aiohttp import web

from test_device_validation import env, emby_login, code, UID, NET, via  # noqa: F401
import test_device_validation as tdv

DEV = "app-pc-7f3a9c21"


async def api(c, **body):
    r = await c.post("/__gate/api", headers=via(), json=body)
    return r.status, await r.json()


async def test_appli_qr_code_puis_code_puis_tranquille(env):  # noqa: F811
    make, seen, ini = env
    p, c = await make()
    assert (await emby_login(c, DEV)).status == 401              # appli inconnue
    st, d = await api(c, step="login", user="bob", pw="faux", device_id=DEV)
    assert st == 401 and not d["ok"]
    st, d = await api(c, step="login", user="bob", pw="secret", device_id=DEV,
                      device="PC salon", app="Emby Proxy Player")
    assert st == 200 and d["step"] == "enroll" and "<svg" in d["svg"]
    assert d["uri"].startswith("otpauth://totp/")
    st, bad = await api(c, step="enroll", ticket=d["ticket"], code="000000")
    assert st == 401 and not p.devtrust.secret(UID, ini.parent)
    st, ok = await api(c, step="enroll", ticket=d["ticket"], code=code(key=d["secret"]))
    assert st == 200 and ok["ok"] and ok["days"] == 180
    assert p.devtrust.is_trusted(UID, DEV)
    assert (await emby_login(c, DEV)).status == 200              # l'appli se connecte
    # autre appareil : code seulement (QR deja scanne)
    st, d = await api(c, step="login", user="bob", pw="secret", device_id="app-mac-01")
    assert d["step"] == "code" and "svg" not in d
    st, ok = await api(c, step="code", ticket=d["ticket"], code=code(1, d and p.devtrust.secret(UID, ini.parent)))
    assert ok["ok"] and p.devtrust.is_trusted(UID, "app-mac-01")
    # deja valide : rien a faire
    st, d = await api(c, step="login", user="bob", pw="secret", device_id=DEV)
    assert d["ok"]
    # identifiant devinable refuse
    st, d = await api(c, step="login", user="bob", pw="secret", device_id="42")
    assert st == 400


async def test_ticket_lie_a_l_appareil_et_expire(env):  # noqa: F811
    make, seen, ini = env
    p, c = await make()
    st, d = await api(c, step="code", ticket="invente", code="123456")
    assert st == 400
    # un ticket de la page navigateur ne valide pas d'appareil d'appli
    r = await c.post("/__gate", headers=tdv.nav(), data={"step": "login", "user": "bob",
                                                         "pw": "secret"})
    t = re.search(r'name="ticket" value="([^"]+)"', await r.text()).group(1)
    st, d = await api(c, step="enroll", ticket=t, code="123456")
    assert st == 400


async def test_etat_du_compte_avec_sa_cle(env):  # noqa: F811
    make, seen, ini = env
    p, c = await make()
    p.devtrust.set_secret(UID, "bob", tdv.KEY, ini.parent)
    r = await emby_login(c, DEV, pw="secret" + code())
    tok = (await r.json())["AccessToken"]
    h = dict(via(), **{"X-Emby-Token": tok})
    r = await c.get("/__client/status?uid=" + UID, headers=h)
    assert r.status == 200
    d = await r.json()
    assert d["mfa"] == {"enabled": True, "exempt": False, "qr": True}
    assert d["quota"]["enabled"] is False and "downloads" in d
    r = await c.get("/__client/status?uid=" + UID, headers=via())
    assert r.status == 401                                       # sans cle


async def test_etat_du_compte_cle_refusee(aiohttp_server, tmp_path):
    from aiohttp.test_utils import TestClient, TestServer
    import emby_proxy as ep

    async def user(request):
        return web.json_response({}) if request.headers.get("X-Emby-Token") == "BONNE" \
            else web.Response(status=401)
    app = web.Application()
    app.router.add_get("/emby/Users/{uid}", user)
    srv = await aiohttp_server(app)
    cfg = ep.Settings(tmp_path / "absent.ini", overrides={
        ("proxy", "upstream"): str(srv.make_url("")).rstrip("/"),
        ("cache", "dir"): str(tmp_path / "c"), ("log", "file"): "", ("status", "port"): "0"})
    c = TestClient(TestServer(ep.EmbyProxy(cfg).build_app()))
    await c.start_server()
    try:
        r = await c.get("/__client/status?uid=" + UID, headers={"X-Emby-Token": "FAUSSE"})
        assert r.status == 401
        r = await c.get("/__client/status?uid=" + UID, headers={"X-Emby-Token": "BONNE"})
        assert r.status == 200
    finally:
        await c.close()


async def test_etat_du_compte_quota(env):  # noqa: F811
    make, seen, ini = env
    p, c = await make()
    p.devtrust.set_exempt(UID, "bob", True)
    tok = (await (await emby_login(c, DEV)).json())["AccessToken"]
    p.quota.snapshot = lambda: {
        "enabled": True, "running": True, "dry_run": False,
        "scopes": [{"id": "day", "label": "Jour", "end": "03/01 04:00"}],
        "users": [{"id": UID.upper(), "name": "bob", "state": "ok", "exempt": None,
                   "scopes": {"day": {"used": 600, "allowed": 3600, "remaining": 3000,
                                      "percent": 16.7, "limited": True}}}]}
    d = await (await c.get("/__client/status?uid=" + UID,
                           headers=dict(via(), **{"X-Emby-Token": tok}))).json()
    q = d["quota"]
    assert q["enabled"] and not q["exempt"]
    assert q["scopes"][0]["label"] == "Jour" and q["scopes"][0]["remaining"] == 3000
    assert d["mfa"]["exempt"] is True
