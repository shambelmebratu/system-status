"""Settings → Alerting: every alerting value is managed by admins in the dashboard (the .env value is the default)."""
from test_api_auth import CSRF, client, make_user, session_for, sign_in  # noqa: F401
from app import alerting, database
from app.models import AlertEvent
from app.monitoring import confirm_checks


def test_admin_changes_alerting_and_it_takes_effect(client):
    sign_in(client)
    view = client.get("/api/settings/alerting").json()
    names = {f["name"]: f for f in view["fields"]}
    assert {"alert_after_failures", "reminder_minutes", "cpu_threshold", "cert_alert_days", "zt_token_max_days"} <= set(names)
    default = names["alert_after_failures"]["default"]
    r = client.put("/api/settings/alerting", headers=CSRF, json={"values": {"alert_after_failures": 4, "cpu_threshold": 70, "cert_alert_days": "7, 30,14"}})
    assert r.status_code == 200, r.text
    f = {x["name"]: x for x in r.json()["fields"]}
    assert f["alert_after_failures"]["value"] == 4 and f["alert_after_failures"]["overridden"] and f["cert_alert_days"]["value"] == "30,14,7"
    assert confirm_checks(type("T", (), {"confirm_checks": None})()) == 4                      # used by the checks right away
    assert client.get("/api/dashboard").json()["threshold_defaults"]["cpu"] == 70               # new servers get the new limit
    with database.SessionLocal() as db:
        assert any("Alerting settings changed" in e.message for e in db.query(AlertEvent).filter(AlertEvent.state == "zt_guard"))   # always reported
    # empty = back to the .env value
    r = client.put("/api/settings/alerting", headers=CSRF, json={"values": {"alert_after_failures": ""}}).json()
    assert {x["name"]: x for x in r["fields"]}["alert_after_failures"] == {**{x["name"]: x for x in r["fields"]}["alert_after_failures"], "value": default, "overridden": False}


def test_alerting_validation_and_admin_only(client):
    sign_in(client)
    bad = [{"cpu_threshold": 150}, {"alert_after_failures": "many"}, {"cert_alert_days": "soon"}, {"nope": 1}, {"usage_warn_percent": 95, "usage_bad_percent": 90}]
    for values in bad:
        assert client.put("/api/settings/alerting", headers=CSRF, json={"values": values}).status_code == 422, values
    make_user(client, "alert-op@example.com", "operator")
    op = session_for("alert-op@example.com", new_password="alerting-op-pass-1")
    assert op.get("/api/settings/alerting").status_code == 403
    assert op.put("/api/settings/alerting", headers=CSRF, json={"values": {"reminder_minutes": 5}}).status_code == 403
    alerting.forget()
