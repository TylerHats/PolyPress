import asyncio
import email
import io
import json
import os
import re
import shutil
import smtplib
import sqlite3
import sys
import tempfile
import time
import unittest
import zipfile
from datetime import datetime, timedelta
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from unittest.mock import MagicMock, patch

# Isolate test database and keys BEFORE importing PolyPress modules
_TMP_DIR = tempfile.mkdtemp(prefix="polypress_test_")
_DB_PATH = os.path.join(_TMP_DIR, "test_polypress.db")
_HIST_DB_PATH = os.path.join(_TMP_DIR, "test_history.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_DB_PATH}"
os.environ["HISTORY_DATABASE_URL"] = f"sqlite:///{_HIST_DB_PATH}"
os.environ["POLYPRESS_MASTER_KEY"] = "test-master-key-for-polypress-suite"
os.environ["JWT_SECRET_KEY"] = "test-jwt-secret-key-for-polypress-suite-32bytes"

BACKEND_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
ROOT_DIR = os.path.realpath(os.path.join(BACKEND_DIR, ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from fastapi.testclient import TestClient
import proxy_utils
import auth as auth_mod

import auth
import automation_worker
import bounce_worker
import crypto_utils
import database as db_mod
import engagement_service
import main as main_mod
import security_utils
import sending_worker
import suppression_service
import webhook_dispatcher
from routes import backup_routes, campaign_routes, embed_routes


def tearDownModule():
    try:
        engagement_service.shutdown_engagement_worker()
        webhook_dispatcher.shutdown_webhook_worker()
    except Exception:
        pass
    try:
        db_mod.engine.dispose()
        db_mod.history_engine.dispose()
    except Exception:
        pass
    shutil.rmtree(_TMP_DIR, ignore_errors=True)


class PolyPressComprehensiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db_mod.init_db()
        main_mod.seed_bootstrap_data()

    def setUp(self):
        # Reset DB rows cleanly for each test
        db = db_mod.SessionLocal()
        try:
            for model in (
                db_mod.WebhookDelivery,
                db_mod.WebhookSubscription,
                db_mod.SuppressionEntry,
                db_mod.AutomationLog,
                db_mod.AutomationState,
                db_mod.AutomationFlow,
                db_mod.SubscriberActivity,
                db_mod.TrackingLog,
                db_mod.QueueItem,
                db_mod.Campaign,
                db_mod.Subscriber,
                db_mod.SubscriberList,
                db_mod.ApiKey,
                db_mod.User,
                db_mod.Tenant,
            ):
                db.query(model).delete()
            gs = db.query(db_mod.GlobalSettings).first()
            if gs:
                gs.public_url = "https://mail.example.org"
                gs.trusted_proxy_ips = "127.0.0.1,::1"
                gs.legacy_unsub_cutoff_campaign_id = 0
                gs.smtp_host = None
                gs.smtp_password = None
                gs.oidc_client_secret = None
                gs.external_backup_auth_header = None
                gs.backup_token = None
                gs.schema_version = db_mod.CURRENT_SCHEMA_VERSION
            db.commit()
        finally:
            db.close()

        db_mod.SCHEMA_MISMATCH = False
        proxy_utils.set_runtime_trusted_proxies(None)
        sending_worker.invalidate_global_settings_cache()
        security_utils.schema_bypass_rate_limiter._events.clear()
        security_utils.login_rate_limiter._events.clear()
        security_utils.totp_rate_limiter._events.clear()

    def _seed_two_tenants(self):
        db = db_mod.SessionLocal()
        try:
            t1 = db_mod.Tenant(
                name="Tenant Alpha",
                smtp_host="93.184.216.34",
                smtp_port=587,
                smtp_username="alpha",
                smtp_password="alpha-smtp-secret-password",
                imap_host="93.184.216.34",
                imap_username="bounce@alpha.example.org",
                imap_password="alpha-imap-secret",
                imap_use_ssl=True,
                bounce_email="bounce@alpha.example.org",
                dkim_domain="alpha.example.org",
                verp_enabled=True,
                speed_emails_per_hour=0,
                max_sending_threads=10,
            )
            t2 = db_mod.Tenant(
                name="Tenant Beta",
                smtp_host="93.184.216.34",
                smtp_port=587,
                bounce_email="bounce@beta.example.org",
                dkim_domain="beta.example.org",
                verp_enabled=True,
                speed_emails_per_hour=0,
                max_sending_threads=10,
            )
            db.add_all([t1, t2])
            db.commit()
            db.refresh(t1)
            db.refresh(t2)

            super_admin = db_mod.User(
                email="super@example.org",
                name="Super Admin",
                role="super_admin",
                password_hash=auth.hash_password("SuperPass123!"),
                is_active=True,
                auth_type="local",
            )
            admin1 = db_mod.User(
                email="admin1@alpha.example.org",
                name="Admin Alpha",
                role="tenant_admin",
                tenant_id=t1.id,
                allowed_tenants=[t1.id],
                password_hash=auth.hash_password("AlphaPass123!"),
                is_active=True,
                auth_type="local",
            )
            admin2 = db_mod.User(
                email="admin2@beta.example.org",
                name="Admin Beta",
                role="tenant_admin",
                tenant_id=t2.id,
                allowed_tenants=[t2.id],
                password_hash=auth.hash_password("BetaPass123!"),
                is_active=True,
                auth_type="local",
            )
            db.add_all([super_admin, admin1, admin2])
            db.commit()

            list1 = db_mod.SubscriberList(tenant_id=t1.id, name="Alpha Main", custom_fields=[{"key": "name", "label": "Name", "type": "text"}])
            list1b = db_mod.SubscriberList(tenant_id=t1.id, name="Alpha Secondary", custom_fields=[{"key": "name", "label": "Name", "type": "text"}])
            list2 = db_mod.SubscriberList(tenant_id=t2.id, name="Beta Main", custom_fields=[{"key": "name", "label": "Name", "type": "text"}])
            db.add_all([list1, list1b, list2])
            db.commit()
            db.refresh(list1)
            db.refresh(list1b)
            db.refresh(list2)

            sub1 = db_mod.Subscriber(tenant_id=t1.id, list_id=list1.id, email="alice@example.net", name="Alice", status="active", custom_data={"company": "Acme"})
            sub1b = db_mod.Subscriber(tenant_id=t1.id, list_id=list1b.id, email="alice@example.net", name="Alice", status="active")
            sub2 = db_mod.Subscriber(tenant_id=t2.id, list_id=list2.id, email="victim@secret-corp.test", name="Victim Secret", status="active")
            db.add_all([sub1, sub1b, sub2])
            db.commit()
            db.refresh(sub1)
            db.refresh(sub1b)
            db.refresh(sub2)

            camp1 = db_mod.Campaign(
                tenant_id=t1.id,
                list_id=list1.id,
                list_ids=[list1.id],
                name="Alpha Camp",
                subject="Alpha Subject",
                preheader="Alpha preheader",
                body_html='<p>Hello {{name}}</p><p><a href="https://alpha.example.org/promo">Go</a></p><p><a href="{{unsubscribe_url}}">Unsubscribe</a></p>',
                status="draft",
            )
            camp2 = db_mod.Campaign(
                tenant_id=t2.id,
                list_id=list2.id,
                list_ids=[list2.id],
                name="Beta Camp",
                subject="Beta Subject",
                body_html='<p>Beta {{name}}</p><a href="{{unsubscribe_url}}">Unsub</a>',
                status="draft",
            )
            db.add_all([camp1, camp2])
            db.commit()
            db.refresh(camp1)
            db.refresh(camp2)

            return {
                "t1": t1.id,
                "t2": t2.id,
                "list1": list1.id,
                "list1b": list1b.id,
                "list2": list2.id,
                "sub1": sub1.id,
                "sub1b": sub1b.id,
                "sub2": sub2.id,
                "camp1": camp1.id,
                "camp2": camp2.id,
            }
        finally:
            db.close()

    def _auth_headers(self, email_addr: str) -> dict:
        tok = auth.create_access_token({"sub": email_addr})
        return {"Authorization": f"Bearer {tok}"}

    # 1. Cross-tenant IDOR in tracking_routes, automation_routes, automation_worker
    def test_01_cross_tenant_idor_blocked(self):
        ids = self._seed_two_tenants()
        db = db_mod.SessionLocal()
        try:
            hook = db_mod.WebhookSubscription(
                tenant_id=ids["t1"],
                url="https://93.184.216.34/hook",
                secret="hook-secret-123",
                events=["*"],
                active=True,
            )
            db.add(hook)
            db.commit()
        finally:
            db.close()

        client = TestClient(main_mod.app)

        # Request open pixel for Tenant 1 campaign + Tenant 2 subscriber -> must NOT log, update victim, or queue webhook
        res_open = client.get(
            f"/api/track/open/{ids['camp1']}/{ids['sub2']}.gif",
            headers={"User-Agent": "Mozilla/5.0 Chrome/120.0"},
        )
        self.assertEqual(res_open.status_code, 200)

        # Request click redirect with Tenant 1 sig + Tenant 2 subscriber -> must NOT log or leak victim email to webhook
        sig = auth.sign_url_token(f"click:{ids['camp1']}:{ids['sub2']}:https://alpha.example.org/promo")
        res_click = client.get(
            f"/api/track/click/{ids['camp1']}/{ids['sub2']}",
            params={"url": "https://alpha.example.org/promo", "sig": sig},
            headers={"User-Agent": "Mozilla/5.0 Chrome/120.0"},
            follow_redirects=False,
        )
        self.assertEqual(res_click.status_code, 307)

        db = db_mod.SessionLocal()
        try:
            self.assertEqual(db.query(db_mod.TrackingLog).count(), 0)
            self.assertEqual(db.query(db_mod.WebhookDelivery).count(), 0)
            victim = db.query(db_mod.Subscriber).filter(db_mod.Subscriber.id == ids["sub2"]).first()
            self.assertEqual(victim.opens_count, 0)
        finally:
            db.close()

        # Automation routes IDOR: Tenant 1 admin tries to reference Tenant 2 list or campaign
        hdr1 = self._auth_headers("admin1@alpha.example.org")
        res_bad_list = client.post(
            "/api/automations",
            headers=hdr1,
            json={
                "name": "Steal List",
                "flow_data": {"trigger": {"list_ids": [ids["list2"]]}, "nodes": []},
            },
        )
        self.assertEqual(res_bad_list.status_code, 403)

        res_bad_camp = client.post(
            "/api/automations",
            headers=hdr1,
            json={
                "name": "Steal Camp",
                "flow_data": {
                    "trigger": {"list_ids": [ids["list1"]]},
                    "nodes": [{"id": "n1", "type": "action_send_email", "config": {"campaign_id": ids["camp2"]}}],
                },
            },
        )
        self.assertEqual(res_bad_camp.status_code, 403)

        # Valid automation created, then PUT attempts cross-tenant campaign in nested branch -> 403
        res_ok = client.post(
            "/api/automations",
            headers=hdr1,
            json={"name": "Valid Flow", "flow_data": {"trigger": {"list_ids": [ids["list1"]]}, "nodes": []}},
        )
        self.assertEqual(res_ok.status_code, 200)
        flow_id = res_ok.json()["id"]

        res_put_bad = client.put(
            f"/api/automations/{flow_id}",
            headers=hdr1,
            json={
                "flow_data": {
                    "trigger": {"list_ids": [ids["list1"]]},
                    "nodes": [{
                        "id": "c1",
                        "type": "condition",
                        "config": {"enable_else_branch": True},
                        "true_nodes": [{"id": "n2", "type": "action_send_email", "config": {"campaign_id": ids["camp2"]}}],
                        "false_nodes": [],
                    }],
                }
            },
        )
        self.assertEqual(res_put_bad.status_code, 403)

        # Even if a legacy DB row has cross-tenant campaign_id, automation_worker ignores it
        db = db_mod.SessionLocal()
        try:
            flow = db.query(db_mod.AutomationFlow).filter(db_mod.AutomationFlow.id == flow_id).first()
            flow.is_active = True
            flow.flow_data = {
                "trigger": {"list_ids": [ids["list1"]]},
                "nodes": [{"id": "n1", "type": "action_send_email", "config": {"campaign_id": ids["camp2"]}}],
            }
            db.add(db_mod.AutomationState(
                tenant_id=ids["t1"],
                flow_id=flow_id,
                subscriber_id=ids["sub1"],
                current_node_id="n1",
                status="waiting",
                scheduled_for=datetime.utcnow() - timedelta(seconds=5),
            ))
            db.commit()
        finally:
            db.close()

        automation_worker._process_automation_states_tick_sync()
        db = db_mod.SessionLocal()
        try:
            self.assertEqual(db.query(db_mod.QueueItem).count(), 0)
        finally:
            db.close()

    # 2. Stored XSS sanitization, CSP sandbox, HttpOnly cookies, CSRF header
    def test_02_xss_csp_httponly_cookie_and_csrf(self):
        ids = self._seed_two_tenants()
        db = db_mod.SessionLocal()
        try:
            t1 = db.query(db_mod.Tenant).filter(db_mod.Tenant.id == ids["t1"]).first()
            t1.subscription_confirmed_html = (
                '<div>Welcome {name}</div><script>fetch("/api/admin")</script>'
                '<img src="x" onerror="alert(1)"><a href="javascript:alert(2)">click</a>'
                '<style>@import url("https://evil.test/x.css"); body{color:green;}</style>'
            )
            t1.unsubscribed_html = '<h2>Bye {email}</h2><iframe src="https://evil.test"></iframe><svg onload="alert(1)"></svg>'
            sub1 = db.query(db_mod.Subscriber).filter(db_mod.Subscriber.id == ids["sub1"]).first()
            sub1.double_opt_in_token = "tok123456"
            sub1.status = "pending"
            db.commit()
        finally:
            db.close()

        client = TestClient(main_mod.app)

        # Custom confirmation HTML sanitized + CSP sandboxed
        res_conf = client.get("/api/embed/confirm-optin/tok123456")
        self.assertEqual(res_conf.status_code, 200)
        self.assertNotIn("<script", res_conf.text.lower())
        self.assertNotIn("onerror", res_conf.text.lower())
        self.assertNotIn("javascript:", res_conf.text.lower())
        self.assertNotIn("@import", res_conf.text.lower())
        self.assertIn("Welcome Alice", res_conf.text)
        self.assertIn("sandbox;", res_conf.headers.get("content-security-policy", ""))
        self.assertIn("script-src 'none'", res_conf.headers.get("content-security-policy", ""))

        # Custom unsubscribed HTML sanitized + CSP sandboxed
        unsub_sig = auth.sign_url_token(f"unsub:{ids['sub1']}:{ids['camp1']}")
        res_unsub = client.post(
            f"/api/embed/unsubscribe/{ids['sub1']}/{ids['camp1']}?sig={unsub_sig}",
            data={"action": "unsubscribe_all"},
        )
        self.assertEqual(res_unsub.status_code, 200)
        self.assertNotIn("<iframe", res_unsub.text.lower())
        self.assertNotIn("<svg", res_unsub.text.lower())
        self.assertIn("Bye alice@example.net", res_unsub.text)
        self.assertIn("sandbox;", res_unsub.headers.get("content-security-policy", ""))

        # Preview endpoint CSP
        hdr1 = self._auth_headers("admin1@alpha.example.org")
        res_prev = client.get(f"/api/campaigns/{ids['camp1']}/preview", headers=hdr1)
        self.assertEqual(res_prev.status_code, 200)
        self.assertIn("script-src 'none'", res_prev.headers.get("content-security-policy", ""))

        # Login sets HttpOnly cookie and cookie-auth requires X-Requested-With on POST
        cookie_client = TestClient(main_mod.app)
        login_res = cookie_client.post(
            "/api/auth/login",
            json={"email": "admin1@alpha.example.org", "password": "AlphaPass123!"},
        )
        self.assertEqual(login_res.status_code, 200)
        set_cookie = login_res.headers.get("set-cookie", "")
        self.assertIn("polypress_session=", set_cookie)
        self.assertIn("httponly", set_cookie.lower())

        # GET works via HttpOnly cookie
        me_res = cookie_client.get("/api/auth/me")
        self.assertEqual(me_res.status_code, 200)
        self.assertEqual(me_res.json()["email"], "admin1@alpha.example.org")

        # Cookie-authenticated POST without CSRF header is blocked (403)
        csrf_fail = cookie_client.post("/api/lists", json={"name": "CSRF List"})
        self.assertEqual(csrf_fail.status_code, 403)

        # Cookie-authenticated POST with X-Requested-With: PolyPress-SPA succeeds
        csrf_ok = cookie_client.post(
            "/api/lists",
            headers={"X-Requested-With": "PolyPress-SPA"},
            json={"name": "Legit List"},
        )
        self.assertEqual(csrf_ok.status_code, 200)

        # Verify app.js no longer persists JWT in localStorage
        app_js_path = os.path.join(BACKEND_DIR, "static", "app.js")
        with open(app_js_path, "r", encoding="utf-8") as f:
            app_js_src = f.read()
        self.assertNotIn("localStorage.setItem('polypress_token'", app_js_src)

    # 3. SSRF protection for saved SMTP/IMAP hosts and direct-MTA MX lookups
    def test_03_ssrf_mail_hosts_and_mx_ips_blocked(self):
        ids = self._seed_two_tenants()
        client = TestClient(main_mod.app)
        hdr1 = self._auth_headers("admin1@alpha.example.org")
        hdr_sa = self._auth_headers("super@example.org")

        # Tenant admin cannot save IMDS or loopback SMTP/IMAP host
        for bad_host in ("169.254.169.254", "127.0.0.1", "::1"):
            r1 = client.put("/api/tenants/my", headers=hdr1, json={"smtp_host": bad_host})
            self.assertEqual(r1.status_code, 400, f"Expected 400 for smtp_host={bad_host}")
            r2 = client.put("/api/tenants/my", headers=hdr1, json={"imap_host": bad_host})
            self.assertEqual(r2.status_code, 400, f"Expected 400 for imap_host={bad_host}")

        # Super admin endpoints also enforce is_safe_mail_host
        r_sa1 = client.post("/api/tenants", headers=hdr_sa, json={"name": "BadT", "smtp_host": "169.254.169.254"})
        self.assertEqual(r_sa1.status_code, 400)
        r_sa2 = client.put(f"/api/tenants/{ids['t1']}", headers=hdr_sa, json={"imap_host": "127.0.0.1"})
        self.assertEqual(r_sa2.status_code, 400)
        r_sa3 = client.put("/api/tenants/global-settings", headers=hdr_sa, json={"smtp_host": "169.254.169.254"})
        self.assertEqual(r_sa3.status_code, 400)

        # resolve_safe_mx_ips rejects loopback, RFC1918, IMDS, CGNAT, v4-mapped, fe80::1
        for ip_target in ("127.0.0.1", "10.0.0.1", "192.168.1.10", "172.16.0.5", "169.254.169.254", "100.64.0.1", "::ffff:169.254.169.254", "fe80::1"):
            ok, _reason, _ips = security_utils.resolve_safe_mx_ips(ip_target)
            self.assertFalse(ok, f"Expected resolve_safe_mx_ips to block {ip_target}")

        ok_pub, _reason_pub, pub_ips = security_utils.resolve_safe_mx_ips("93.184.216.34")
        self.assertTrue(ok_pub)
        self.assertEqual(pub_ips, ["93.184.216.34"])

        # send_direct_mta refuses to open SMTP connection when MX resolves to IMDS/private IP
        db = db_mod.SessionLocal()
        try:
            t1 = db.query(db_mod.Tenant).filter(db_mod.Tenant.id == ids["t1"]).first()
            t1.direct_send = True
            db.commit()
            item = db_mod.QueueItem(id=1, tenant_id=t1.id, campaign_id=ids["camp1"], subscriber_id=ids["sub1"], email="u@evil.test", subject="Hi", body_html="<p>x</p>")
            with patch("sending_worker.get_mx_records", return_value=["imds.evil.test"]), \
                 patch("security_utils._resolve_host_ips", return_value=[__import__("ipaddress").ip_address("169.254.169.254")]), \
                 patch("sending_worker.smtplib.SMTP") as mock_smtp:
                success, _is_trans, code, msg, is_bounce = sending_worker.send_direct_mta(item, t1)
                self.assertFalse(success)
                self.assertFalse(is_bounce)
                self.assertIn("Blocked unsafe MX", msg)
                mock_smtp.assert_not_called()
        finally:
            db.close()

    # 4. Merge-tag open redirect prevention, update_routes bypass hardening, install.sh
    def test_04_merge_tag_redirect_and_schema_bypass_hardening(self):
        self._seed_two_tenants()
        sub = db_mod.Subscriber(
            id=55,
            email="attacker@example.net",
            name='<a href="https://evil.example/phish">Click Here</a>',
            custom_data={"site": "https://evil.example/bounce", "promo_code": "SAVE 20&x=1"},
        )
        tmpl = (
            '<div>Hi {{name}}</div>'
            '<a href="{{site}}">Dynamic Host Link</a>'
            '<a href="https://trusted.example.org/offer?code={{promo_code}}">Fixed Host Link</a>'
            '<a href="{{unsubscribe_url}}">Unsub</a>'
        )
        rendered = campaign_routes.render_email_template(
            body_html=tmpl,
            subscriber=sub,
            tracking_domain="https://mail.example.org",
            campaign_id=10,
            subscriber_id=55,
        )
        # Evil link inside {{name}} must be HTML-escaped and NOT converted to signed click redirect
        self.assertIn("&lt;a href=&quot;https://evil.example/phish&quot;&gt;", rendered)
        self.assertNotIn("evil.example%2Fphish", rendered)
        # Fully subscriber-controlled host href="{{site}}" must NOT mint an HMAC-signed click redirect
        self.assertNotIn("evil.example%2Fbounce", rendered)
        self.assertNotIn("/api/track/click/10/55?url=https%3A%2F%2Fevil.example", rendered)
        # Fixed-host URL with merge tag in query string MUST be safely URL-encoded and signed
        self.assertIn("/api/track/click/10/55?url=https%3A%2F%2Ftrusted.example.org%2Foffer%3Fcode%3DSAVE%252020%2526x%253D1&sig=", rendered)

        # Schema bypass endpoint tests
        client = TestClient(main_mod.app)
        # Disabled when SCHEMA_MISMATCH is False
        res_inactive = client.post("/api/admin/update/bypass-schema-check", json={"email": "super@example.org", "password": "SuperPass123!"})
        self.assertEqual(res_inactive.status_code, 400)

        # Enable SCHEMA_MISMATCH and TOTP on super_admin
        totp_sec = auth.generate_totp_secret()
        db = db_mod.SessionLocal()
        try:
            sa = db.query(db_mod.User).filter(db_mod.User.email == "super@example.org").first()
            sa.totp_enabled = True
            sa.totp_secret = totp_sec
            db.commit()
        finally:
            db.close()

        db_mod.SCHEMA_MISMATCH = True
        with patch("routes.update_routes.schedule_restart"):
            # Missing TOTP returns uniform 401
            r_no_totp = client.post(
                "/api/admin/update/bypass-schema-check",
                json={"email": "super@example.org", "password": "SuperPass123!"},
            )
            self.assertEqual(r_no_totp.status_code, 401)
            # Wrong password returns exact same uniform detail (no password oracle)
            r_bad_pw = client.post(
                "/api/admin/update/bypass-schema-check",
                json={"email": "super@example.org", "password": "WrongPassword", "totp_code": "000000"},
            )
            self.assertEqual(r_bad_pw.status_code, 401)
            self.assertEqual(r_no_totp.json()["detail"], r_bad_pw.json()["detail"])

            # Compute current valid TOTP code and succeed
            import hmac as _hmac, hashlib as _hashlib, struct as _struct, base64 as _b64
            key = _b64.b32decode(totp_sec + "=" * ((8 - len(totp_sec) % 8) % 8))
            step = int(time.time() // 30)
            digest = _hmac.new(key, _struct.pack(">Q", step), _hashlib.sha1).digest()
            off = digest[19] & 15
            code = f"{(_struct.unpack('>I', digest[off:off+4])[0] & 0x7fffffff) % 1000000:06d}"

            r_ok = client.post(
                "/api/admin/update/bypass-schema-check",
                json={"email": "super@example.org", "password": "SuperPass123!", "totp_code": code},
            )
            self.assertEqual(r_ok.status_code, 200)
            self.assertFalse(db_mod.SCHEMA_MISMATCH)

            # Rate limiting after 5 attempts
            db_mod.SCHEMA_MISMATCH = True
            for _ in range(5):
                client.post(
                    "/api/admin/update/bypass-schema-check",
                    json={"email": "rate@example.org", "password": "bad"},
                )
            r_429 = client.post(
                "/api/admin/update/bypass-schema-check",
                json={"email": "rate@example.org", "password": "bad"},
            )
            self.assertEqual(r_429.status_code, 429)

        # Verify install.sh no longer uses --forwarded-allow-ips=*
        with open(os.path.join(ROOT_DIR, "install.sh"), "r", encoding="utf-8") as f:
            install_src = f.read()
        self.assertNotIn("--forwarded-allow-ips=*", install_src)

    # 5. A/B split-test winner dispatch bug + 10. Lazy HTML rendering
    def test_05_and_10_ab_split_winner_and_lazy_render(self):
        ids = self._seed_two_tenants()
        db = db_mod.SessionLocal()
        try:
            # Add 9 more subscribers (total 10 in list1)
            for i in range(2, 11):
                db.add(db_mod.Subscriber(
                    tenant_id=ids["t1"],
                    list_id=ids["list1"],
                    email=f"sub{i}@example.net",
                    name=f"Sub {i}",
                    status="active",
                ))
            camp = db.query(db_mod.Campaign).filter(db_mod.Campaign.id == ids["camp1"]).first()
            camp.ab_testing_enabled = True
            camp.ab_test_ratio = 0.2
            camp.ab_test_hours = 2
            camp.ab_winner_criteria = "open_rate"
            camp.ab_variants = [
                {"id": "B", "subject": "Variant B Subject", "body_html": "<p>Variant B for {{name}}</p><a href='{{unsubscribe_url}}'>Unsub</a>"}
            ]
            db.commit()
        finally:
            db.close()

        client = TestClient(main_mod.app)
        hdr1 = self._auth_headers("admin1@alpha.example.org")
        res_launch = client.post(f"/api/campaigns/{ids['camp1']}/launch", headers=hdr1, json={})
        self.assertEqual(res_launch.status_code, 200)

        # Check lazy QueueItems (body_html is None) and 2 test items staged
        db = db_mod.SessionLocal()
        try:
            q_items = db.query(db_mod.QueueItem).filter(db_mod.QueueItem.campaign_id == ids["camp1"]).all()
            self.assertEqual(len(q_items), 2)
            for qi in q_items:
                self.assertIsNone(qi.body_html)
            q_ids = [qi.id for qi in q_items]
        finally:
            db.close()

        # Deliver the 2 initial test items with mocked SMTP
        sent_bodies = []
        def fake_send(item, tenant, body_html_override=None):
            sent_bodies.append((item.id, item.ab_variant, body_html_override))
            return True, True, 250, "Sent successfully", False

        with patch("sending_worker.send_external_smtp", side_effect=fake_send):
            for qid in q_ids:
                sending_worker.deliver_item_task(qid)

        self.assertEqual(len(sent_bodies), 2)
        for _qid, _var, body_str in sent_bodies:
            self.assertIn("/api/track/open/", body_str)

        # Verify campaign MUST stay 'sending' (NOT 'completed') and QueueItem.body_html stays None
        db = db_mod.SessionLocal()
        try:
            camp = db.query(db_mod.Campaign).filter(db_mod.Campaign.id == ids["camp1"]).first()
            self.assertEqual(camp.status, "sending")
            self.assertIsNone(camp.ab_winning_variant)
            for qi in db.query(db_mod.QueueItem).filter(db_mod.QueueItem.campaign_id == ids["camp1"]).all():
                self.assertIsNone(qi.body_html)

            # Run a queue tick BEFORE ab_test_hours expires -> still must stay 'sending'
            with patch("sending_worker.executor.submit"):
                sending_worker._process_queue_tick_sync(0.0)
            db.refresh(camp)
            self.assertEqual(camp.status, "sending")

            # Record a real open for Variant B and rewind sent_at past ab_test_hours
            b_item = db.query(db_mod.QueueItem).filter(
                db_mod.QueueItem.campaign_id == ids["camp1"],
                db_mod.QueueItem.ab_variant == "B",
            ).first()
            self.assertIsNotNone(b_item)
            db.add(db_mod.TrackingLog(
                tenant_id=ids["t1"],
                campaign_id=ids["camp1"],
                subscriber_id=b_item.subscriber_id,
                event_type="open",
                ab_variant="B",
                is_bot=False,
            ))
            camp.sent_at = datetime.utcnow() - timedelta(hours=3)
            db.commit()
        finally:
            db.close()

        # Now tick evaluates A/B test, crowns Variant B, and queues remaining 8 lazily
        with patch("sending_worker.executor.submit"):
            sending_worker._process_queue_tick_sync(0.0)
        db = db_mod.SessionLocal()
        try:
            camp = db.query(db_mod.Campaign).filter(db_mod.Campaign.id == ids["camp1"]).first()
            self.assertEqual(camp.ab_winning_variant, "B")
            self.assertEqual(camp.status, "sending")
            all_q = db.query(db_mod.QueueItem).filter(db_mod.QueueItem.campaign_id == ids["camp1"]).all()
            self.assertEqual(len(all_q), 10)
            pending_q = [q for q in all_q if q.status in ("pending", "sending")]
            self.assertEqual(len(pending_q), 8)
            for q in pending_q:
                self.assertEqual(q.ab_variant, "B")
                self.assertIsNone(q.body_html)
            rem_ids = [q.id for q in pending_q]
        finally:
            db.close()

        with patch("sending_worker.send_external_smtp", side_effect=fake_send):
            for qid in rem_ids:
                sending_worker.deliver_item_task(qid)

        db = db_mod.SessionLocal()
        try:
            camp = db.query(db_mod.Campaign).filter(db_mod.Campaign.id == ids["camp1"]).first()
            self.assertEqual(camp.status, "completed")
            self.assertEqual(camp.sent_count, 10)
        finally:
            db.close()

    # 6. Non-recipient 5xx errors must NOT mark subscribers as hard-bounced
    def test_06_non_recipient_5xx_does_not_bounce_subscriber(self):
        ids = self._seed_two_tenants()
        db = db_mod.SessionLocal()
        try:
            for idx, (err_obj, label) in enumerate([
                (smtplib.SMTPAuthenticationError(535, b"5.7.8 Authentication credentials invalid"), "auth535"),
                (smtplib.SMTPDataError(554, b"5.7.1 Relay access denied"), "relay554"),
                (smtplib.SMTPResponseException(550, b"5.7.1 Policy rejected sender"), "policy550"),
            ], start=1):
                sub = db_mod.Subscriber(tenant_id=ids["t1"], list_id=ids["list1"], email=f"{label}@example.net", status="active")
                db.add(sub)
                db.commit()
                db.refresh(sub)

                qi = db_mod.QueueItem(
                    tenant_id=ids["t1"],
                    campaign_id=ids["camp1"],
                    subscriber_id=sub.id,
                    email=sub.email,
                    subject="Subj",
                    body_html="<p>Hi</p>",
                    status="pending",
                )
                camp = db.query(db_mod.Campaign).filter(db_mod.Campaign.id == ids["camp1"]).first()
                camp.status = "sending"
                db.add(qi)
                db.commit()
                db.refresh(qi)

                sending_worker.thread_local.smtp_conns = {}
                with patch("sending_worker.smtplib.SMTP") as mock_smtp_cls:
                    mock_srv = MagicMock()
                    mock_smtp_cls.return_value = mock_srv
                    mock_srv.sendmail.side_effect = err_obj
                    sending_worker.deliver_item_task(qi.id)

                db.refresh(qi)
                db.refresh(sub)
                db.refresh(camp)
                self.assertEqual(qi.status, "failed")
                self.assertEqual(sub.status, "active", f"{label} should NOT mark subscriber bounced")
                self.assertEqual(camp.bounce_count, 0)
                self.assertFalse(suppression_service.is_suppressed(db, ids["t1"], sub.email))

            # Also unconfigured SMTP (no host anywhere) must not bounce subscriber
            t1 = db.query(db_mod.Tenant).filter(db_mod.Tenant.id == ids["t1"]).first()
            t1.smtp_host = None
            t1.direct_send = False
            camp.status = "sending"
            qi_unconf = db_mod.QueueItem(
                tenant_id=ids["t1"],
                campaign_id=ids["camp1"],
                subscriber_id=ids["sub1"],
                email="alice@example.net",
                subject="Subj",
                body_html="<p>Hi</p>",
                status="pending",
            )
            db.add(qi_unconf)
            db.commit()
            db.refresh(qi_unconf)
            sending_worker.thread_local.smtp_conns = {}
            sending_worker.deliver_item_task(qi_unconf.id)
            db.refresh(qi_unconf)
            sub1 = db.query(db_mod.Subscriber).filter(db_mod.Subscriber.id == ids["sub1"]).first()
            self.assertEqual(qi_unconf.status, "failed")
            self.assertEqual(sub1.status, "active")

            # Genuine recipient 550 5.1.1 User Unknown DOES hard-bounce & suppress
            t1.smtp_host = "93.184.216.34"
            camp.status = "sending"
            qi_rec = db_mod.QueueItem(
                tenant_id=ids["t1"],
                campaign_id=ids["camp1"],
                subscriber_id=ids["sub1"],
                email="alice@example.net",
                subject="Subj",
                body_html="<p>Hi</p>",
                status="pending",
            )
            db.add(qi_rec)
            db.commit()
            db.refresh(qi_rec)
            sending_worker.thread_local.smtp_conns = {}
            with patch("sending_worker.smtplib.SMTP") as mock_smtp_cls:
                mock_srv = MagicMock()
                mock_smtp_cls.return_value = mock_srv
                mock_srv.sendmail.side_effect = smtplib.SMTPRecipientsRefused({"alice@example.net": (550, b"5.1.1 User unknown")})
                sending_worker.deliver_item_task(qi_rec.id)

            db.refresh(sub1)
            db.refresh(camp)
            self.assertEqual(sub1.status, "bounced")
            self.assertEqual(camp.bounce_count, 1)
            self.assertTrue(suppression_service.is_suppressed(db, ids["t1"], "alice@example.net"))
        finally:
            db.close()

    # 7. Campaign stats tuple unpacking & canonical bounce/complaint webhook names
    def test_07_campaign_stats_opens_tuple_and_canonical_webhooks(self):
        ids = self._seed_two_tenants()
        db = db_mod.SessionLocal()
        try:
            # 1 subscriber opens 3 times -> unique_opens=1, total_opens=3
            for _ in range(3):
                db.add(db_mod.TrackingLog(
                    tenant_id=ids["t1"],
                    campaign_id=ids["camp1"],
                    subscriber_id=ids["sub1"],
                    event_type="open",
                    is_bot=False,
                ))
            t1 = db.query(db_mod.Tenant).filter(db_mod.Tenant.id == ids["t1"]).first()
            t1.bounce_webhook_token = "tok-bounce-xyz"
            db.add(db_mod.WebhookSubscription(
                tenant_id=ids["t1"],
                url="https://93.184.216.34/wh",
                secret="whsec",
                events=["subscriber.bounce", "subscriber.complaint"],
                active=True,
            ))
            db.commit()
        finally:
            db.close()

        client = TestClient(main_mod.app)
        hdr1 = self._auth_headers("admin1@alpha.example.org")
        res = client.get(f"/api/campaigns/{ids['camp1']}/stats", headers=hdr1)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["opens"], 1)
        self.assertEqual(data["total_opens"], 3)

        # Trigger SendGrid spamreport webhook -> canonical event subscriber.complaint
        res_sg = client.post(
            f"/api/embed/bounces/webhook/sendgrid/{ids['t1']}?token=tok-bounce-xyz",
            json=[{"event": "spamreport", "email": "alice@example.net", "campaign_id": ids["camp1"], "subscriber_id": ids["sub1"]}],
        )
        self.assertEqual(res_sg.status_code, 200)

        db = db_mod.SessionLocal()
        try:
            deliv = db.query(db_mod.WebhookDelivery).all()
            self.assertEqual(len(deliv), 1)
            self.assertEqual(deliv[0].event_type, "subscriber.complaint")
        finally:
            db.close()

    # 8. Wiki documentation drift verification
    def test_08_wiki_documentation_reconciled(self):
        wiki_dir = os.path.realpath(os.path.join(ROOT_DIR, "..", "PolyPress.wiki"))
        self.assertTrue(os.path.isdir(wiki_dir), "PolyPress.wiki directory not found")
        for fname in os.listdir(wiki_dir):
            if not fname.endswith(".md"):
                continue
            with open(os.path.join(wiki_dir, fname), "r", encoding="utf-8") as f:
                content = f.read()
            self.assertNotIn("force outbound connections through the correct IP", content)
            self.assertNotIn("mapping mapping roles", content)
            self.assertNotIn('"recipient": "recipient@domain.com"', content)

    # 9. Event loop offload (asyncio.to_thread) + 11. Engagement pool, index, NOOP skip
    def test_09_and_11_async_offload_engagement_pool_index_and_noop_skip(self):
        ids = self._seed_two_tenants()
        # Verify queue_items(subscriber_id, status) index exists
        con = sqlite3.connect(_DB_PATH)
        try:
            idx_rows = con.execute("PRAGMA index_list(queue_items)").fetchall()
            idx_names = {r[1] for r in idx_rows}
            self.assertIn("ix_queue_items_subscriber_status", idx_names)
        finally:
            con.close()

        # Verify engagement recalculation coalesces without spawning unbounded threads
        db = db_mod.SessionLocal()
        try:
            db.add(db_mod.QueueItem(
                tenant_id=ids["t1"], campaign_id=ids["camp1"], subscriber_id=ids["sub1"],
                email="alice@example.net", subject="s", status="sent",
            ))
            db.add(db_mod.TrackingLog(
                tenant_id=ids["t1"], campaign_id=ids["camp1"], subscriber_id=ids["sub1"],
                event_type="open", is_bot=False,
            ))
            db.commit()
        finally:
            db.close()

        for _ in range(15):
            engagement_service.trigger_engagement_recalc(ids["sub1"])
        self.assertTrue(engagement_service.flush_engagement_recalc(timeout=5.0))

        db = db_mod.SessionLocal()
        try:
            sub1 = db.query(db_mod.Subscriber).filter(db_mod.Subscriber.id == ids["sub1"]).first()
            self.assertEqual(sub1.engagement_score, 5)  # 1 open / 1 sent = 1.0 -> 5 stars
        finally:
            db.close()

        # Verify pooled SMTP skips NOOP when used <15s ago and runs NOOP when idle >=15s
        sending_worker.thread_local.smtp_conns = {}
        mock_srv = MagicMock()
        mock_srv.noop.return_value = (250, b"OK")
        with patch("sending_worker.smtplib.SMTP", return_value=mock_srv) as mock_smtp_cls:
            s1 = sending_worker.get_pooled_smtp("k1", "93.184.216.34", 587, False, True, "u", "p")
            self.assertIs(s1, mock_srv)
            self.assertEqual(mock_smtp_cls.call_count, 1)
            self.assertEqual(mock_srv.noop.call_count, 0)

            # Immediate reuse (<15s) skips NOOP
            s2 = sending_worker.get_pooled_smtp("k1", "93.184.216.34", 587, False, True, "u", "p")
            self.assertIs(s2, mock_srv)
            self.assertEqual(mock_srv.noop.call_count, 0)

            # Simulate 20s idle -> triggers NOOP check
            sending_worker.thread_local.smtp_conns["k1"] = (mock_srv, time.monotonic() - 20.0)
            s3 = sending_worker.get_pooled_smtp("k1", "93.184.216.34", 587, False, True, "u", "p")
            self.assertIs(s3, mock_srv)
            self.assertEqual(mock_srv.noop.call_count, 1)
        sending_worker.close_pooled_smtp("k1")

        # Verify async loop offload runs without freezing concurrent asyncio tasks
        async def _check_nonblocking():
            def slow_tick(_last):
                time.sleep(0.15)
                return 0.01, 0.0, False

            ticks = 0
            async def ticker():
                nonlocal ticks
                for _ in range(4):
                    await asyncio.sleep(0.02)
                    ticks += 1

            with patch("sending_worker._recover_orphaned_queue_items_sync"), \
                 patch("sending_worker._process_queue_tick_sync", side_effect=slow_tick):
                task = asyncio.create_task(sending_worker.process_queue())
                await ticker()
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            self.assertEqual(ticks, 4)

        asyncio.run(_check_nonblocking())

    # 12. HMAC-Signed VERP Bounce Correlation & Tenant-Wide Global Suppression List
    def test_12_hmac_verp_bounce_correlation_and_global_suppression(self):
        ids = self._seed_two_tenants()
        db = db_mod.SessionLocal()
        try:
            t1 = db.query(db_mod.Tenant).filter(db_mod.Tenant.id == ids["t1"]).first()
            sub1 = db.query(db_mod.Subscriber).filter(db_mod.Subscriber.id == ids["sub1"]).first()
            qi = db_mod.QueueItem(
                id=42,
                tenant_id=t1.id,
                campaign_id=ids["camp1"],
                subscriber_id=sub1.id,
                email=sub1.email,
                subject="Hello",
                status="pending",
            )
            msg_bytes, env_sender = sending_worker._build_mime_message_and_envelope(qi, t1, "<p>Hi</p>")
            self.assertIn("+pp-", env_sender)
            parsed_verp = auth.parse_and_verify_verp_address(env_sender, expected_tenant_id=t1.id)
            self.assertIsNotNone(parsed_verp)
            self.assertEqual(parsed_verp["subscriber_id"], sub1.id)

            # Forged DSN without valid HMAC signature MUST be rejected
            forged_dsn = (
                f"From: mailer-daemon@evil.test\r\n"
                f"To: {t1.bounce_email}\r\n"
                f"Subject: Delivery Failure\r\n\r\n"
                f"X-PolyPress-Campaign: {ids['camp1']}\r\n"
                f"X-PolyPress-Subscriber: {sub1.id}\r\n"
                f"X-PolyPress-QueueItem: 42\r\n"
                f"X-PolyPress-Bounce-Sig: deadbeefdeadbeef\r\n"
                f"Diagnostic-Code: smtp; 550 5.1.1 User Unknown\r\n"
                f"Final-Recipient: rfc822; {sub1.email}\r\n"
            ).encode("utf-8")

            mock_imap = MagicMock()
            mock_imap.search.return_value = ("OK", [b"1"])
            mock_imap.fetch.return_value = ("OK", [(b"1 (RFC822)", forged_dsn)])
            with patch("bounce_worker.imaplib.IMAP4_SSL", return_value=mock_imap):
                bounce_worker.process_tenant_bounces(db, t1)
            mock_imap.fetch.assert_called_once()

            db.refresh(sub1)
            self.assertEqual(sub1.status, "active")
            self.assertFalse(suppression_service.is_suppressed(db, t1.id, sub1.email))

            # Valid HMAC-signed VERP DSN MUST bounce subscriber AND suppress across ALL lists in tenant
            valid_dsn = (
                f"From: mailer-daemon@mx.example.net\r\n"
                f"To: {env_sender}\r\n"
                f"Subject: Undelivered Mail Returned to Sender\r\n\r\n"
                f"Diagnostic-Code: smtp; 550 5.1.1 The email account does not exist\r\n"
                f"Final-Recipient: rfc822; {sub1.email}\r\n"
            ).encode("utf-8")
            mock_imap2 = MagicMock()
            mock_imap2.search.return_value = ("OK", [b"2"])
            mock_imap2.fetch.return_value = ("OK", [(b"2 (RFC822)", valid_dsn)])
            with patch("bounce_worker.imaplib.IMAP4_SSL", return_value=mock_imap2):
                bounce_worker.process_tenant_bounces(db, t1)
            mock_imap2.fetch.assert_called_once()

            db.refresh(sub1)
            sub1b = db.query(db_mod.Subscriber).filter(db_mod.Subscriber.id == ids["sub1b"]).first()
            self.assertEqual(sub1.status, "bounced")
            self.assertEqual(sub1b.status, "bounced")  # Cross-list propagation in same tenant!
            self.assertTrue(suppression_service.is_suppressed(db, t1.id, sub1.email))
        finally:
            db.close()

        # CSV import onto secondary list respects global suppression
        client = TestClient(main_mod.app)
        hdr1 = self._auth_headers("admin1@alpha.example.org")
        csv_content = "email,name\nalice@example.net,Alice Again\nfresh@example.net,Fresh\n"
        res_imp = client.post(
            f"/api/lists/{ids['list1b']}/import",
            headers=hdr1,
            files={"file": ("contacts.csv", csv_content.encode("utf-8"), "text/csv")},
            data={"mapping": json.dumps({"email": "email", "name": "name"})},
        )
        self.assertEqual(res_imp.status_code, 200)
        self.assertEqual(res_imp.json()["suppressed"], 1)

        db = db_mod.SessionLocal()
        try:
            alice_b = db.query(db_mod.Subscriber).filter(db_mod.Subscriber.id == ids["sub1b"]).first()
            self.assertEqual(alice_b.status, "bounced")
        finally:
            db.close()

        # Suppression CRUD endpoints
        res_list_sup = client.get("/api/tenants/my/suppressions", headers=hdr1)
        self.assertEqual(res_list_sup.status_code, 200)
        self.assertEqual(res_list_sup.json()["total"], 1)
        sup_id = res_list_sup.json()["suppressions"][0]["id"]

        res_add_sup = client.post(
            "/api/tenants/my/suppressions",
            headers=hdr1,
            json={"email": "manual-block@example.net", "reason": "manual", "details": "Requested block"},
        )
        self.assertEqual(res_add_sup.status_code, 200)

        res_del_sup = client.delete(f"/api/tenants/my/suppressions/{sup_id}", headers=hdr1)
        self.assertEqual(res_del_sup.status_code, 200)

    # 13. Encryption at rest in SQLite & backup ZIPs + legacy plaintext migration
    def test_13_encryption_at_rest_in_sqlite_and_backups(self):
        ids = self._seed_two_tenants()
        db = db_mod.SessionLocal()
        try:
            t1 = db.query(db_mod.Tenant).filter(db_mod.Tenant.id == ids["t1"]).first()
            t1.dkim_private_key = "-----BEGIN RSA PRIVATE KEY-----\nSUPERSECRETKEY\n-----END RSA PRIVATE KEY-----"
            t1.bounce_webhook_token = "bounce-tok-plain"
            gs = db.query(db_mod.GlobalSettings).first()
            gs.oidc_client_secret = "oidc-secret-xyz"
            gs.smtp_password = "global-smtp-password"
            gs.backup_token = "backup-secret-tok"
            gs.external_backup_auth_header = "Bearer ext-backup-secret"
            sa = db.query(db_mod.User).filter(db_mod.User.email == "super@example.org").first()
            sa.totp_secret = "JBSWY3DPEHPK3PXP"
            wh = db_mod.WebhookSubscription(
                tenant_id=t1.id, url="https://93.184.216.34/wh", secret="wh-signing-secret", events=["*"], active=True
            )
            db.add(wh)
            db.commit()

            # ORM reads return exact plaintext transparently
            db.refresh(t1)
            db.refresh(gs)
            db.refresh(sa)
            db.refresh(wh)
            self.assertEqual(t1.smtp_password, "alpha-smtp-secret-password")
            self.assertEqual(t1.imap_password, "alpha-imap-secret")
            self.assertIn("SUPERSECRETKEY", t1.dkim_private_key)
            self.assertEqual(gs.oidc_client_secret, "oidc-secret-xyz")
            self.assertEqual(sa.totp_secret, "JBSWY3DPEHPK3PXP")
            self.assertEqual(wh.secret, "wh-signing-secret")
        finally:
            db.close()

        # Raw sqlite3 inspection MUST show enc:v1: and zero plaintext secrets
        con = sqlite3.connect(_DB_PATH)
        try:
            row_t = con.execute("SELECT smtp_password, imap_password, dkim_private_key, bounce_webhook_token FROM tenants WHERE id = ?", (ids["t1"],)).fetchone()
            for col_val in row_t:
                self.assertTrue(col_val.startswith("enc:v1:"), f"Expected encrypted tenant secret, got {col_val[:12]}")
            row_gs = con.execute("SELECT oidc_client_secret, smtp_password, backup_token, external_backup_auth_header FROM global_settings LIMIT 1").fetchone()
            for col_val in row_gs:
                self.assertTrue(col_val.startswith("enc:v1:"))
            row_u = con.execute("SELECT totp_secret FROM users WHERE email = 'super@example.org'").fetchone()
            self.assertTrue(row_u[0].startswith("enc:v1:"))
            row_wh = con.execute("SELECT secret FROM webhook_subscriptions LIMIT 1").fetchone()
            self.assertTrue(row_wh[0].startswith("enc:v1:"))

            # Legacy plaintext migration on init_db()
            con.execute("UPDATE tenants SET smtp_password = 'legacy-plaintext-password' WHERE id = ?", (ids["t1"],))
            con.commit()
        finally:
            con.close()

        db_mod.init_db()
        con = sqlite3.connect(_DB_PATH)
        try:
            migrated_val = con.execute("SELECT smtp_password FROM tenants WHERE id = ?", (ids["t1"],)).fetchone()[0]
            self.assertTrue(migrated_val.startswith("enc:v1:"))
            self.assertNotIn("legacy-plaintext-password", migrated_val)
        finally:
            con.close()

        # Generated backup ZIP contains only encrypted values (no plaintext secrets)
        orig_backup_dir = backup_routes.BACKUP_DIR
        tmp_bdir = os.path.join(_TMP_DIR, "backups")
        backup_routes.BACKUP_DIR = tmp_bdir
        try:
            db = db_mod.SessionLocal()
            try:
                zip_name = backup_routes.perform_system_backup(db)
            finally:
                db.close()
            zip_path = os.path.join(tmp_bdir, zip_name)
            with zipfile.ZipFile(zip_path, "r") as zf:
                db_bytes = zf.read("polypress.db")
            self.assertNotIn(b"alpha-imap-secret", db_bytes)
            self.assertNotIn(b"legacy-plaintext-password", db_bytes)
            self.assertNotIn(b"SUPERSECRETKEY", db_bytes)
            self.assertNotIn(b"oidc-secret-xyz", db_bytes)
            self.assertNotIn(b"JBSWY3DPEHPK3PXP", db_bytes)
        finally:
            backup_routes.BACKUP_DIR = orig_backup_dir

    # 14. Durable Outbound Webhook Queue + Replay-Resistant Signatures + Pre-Flight Linter
    def test_14_durable_webhook_queue_retries_and_preflight_linter(self):
        ids = self._seed_two_tenants()
        db = db_mod.SessionLocal()
        try:
            sub_wh = db_mod.WebhookSubscription(
                tenant_id=ids["t1"],
                url="https://93.184.216.34/webhook",
                secret="super-webhook-secret",
                events=["email.sent"],
                active=True,
            )
            db.add(sub_wh)
            db.commit()
        finally:
            db.close()

        # Enqueue webhook delivery
        created = webhook_dispatcher.trigger_webhook(ids["t1"], "email.sent", {"campaign_id": ids["camp1"], "email": "alice@example.net"})
        self.assertEqual(len(created), 1)
        delivery_uuid = created[0]

        # Attempt 1 fails with HTTP 500 -> stays pending with backoff, attempts == 1
        db = db_mod.SessionLocal()
        try:
            d_pk = db.query(db_mod.WebhookDelivery.id).filter(db_mod.WebhookDelivery.delivery_id == delivery_uuid).scalar()
        finally:
            db.close()

        fail_resp = MagicMock(status_code=500, text="Internal Server Error")
        with patch("webhook_dispatcher.requests.post", return_value=fail_resp):
            webhook_dispatcher.deliver_webhook_row(d_pk)

        db = db_mod.SessionLocal()
        try:
            d_row = db.query(db_mod.WebhookDelivery).filter(db_mod.WebhookDelivery.id == d_pk).first()
            self.assertEqual(d_row.status, "pending")
            self.assertEqual(d_row.attempts, 1)
            self.assertEqual(d_row.last_status_code, 500)
            self.assertGreater(d_row.next_attempt_at, datetime.utcnow())
            d_row.next_attempt_at = datetime.utcnow() - timedelta(seconds=1)
            db.commit()
        finally:
            db.close()

        # Attempt 2 succeeds with HTTP 200 -> captures replay-resistant signature headers
        captured = {}
        ok_resp = MagicMock(status_code=200, text="OK")
        def fake_post(url, data=None, headers=None, **_kwargs):
            captured["url"] = url
            captured["body"] = data.decode("utf-8") if isinstance(data, bytes) else data
            captured["headers"] = dict(headers or {})
            return ok_resp

        with patch("webhook_dispatcher.requests.post", side_effect=fake_post):
            webhook_dispatcher.deliver_webhook_row(d_pk)

        db = db_mod.SessionLocal()
        try:
            d_row = db.query(db_mod.WebhookDelivery).filter(db_mod.WebhookDelivery.id == d_pk).first()
            self.assertEqual(d_row.status, "delivered")
            self.assertEqual(d_row.attempts, 2)
        finally:
            db.close()

        hdrs = captured["headers"]
        self.assertEqual(hdrs["X-PolyPress-Delivery-Id"], delivery_uuid)
        self.assertTrue(
            webhook_dispatcher.verify_webhook_signature(
                secret="super-webhook-secret",
                raw_body=captured["body"],
                timestamp=hdrs["X-PolyPress-Timestamp"],
                delivery_id=hdrs["X-PolyPress-Delivery-Id"],
                signature_header=hdrs["X-PolyPress-Signature-256"],
                now_ts=int(hdrs["X-PolyPress-Timestamp"]),
            )
        )
        # Tampered body fails verification
        self.assertFalse(
            webhook_dispatcher.verify_webhook_signature(
                secret="super-webhook-secret",
                raw_body=captured["body"] + " ",
                timestamp=hdrs["X-PolyPress-Timestamp"],
                delivery_id=hdrs["X-PolyPress-Delivery-Id"],
                signature_header=hdrs["X-PolyPress-Signature-256"],
                now_ts=int(hdrs["X-PolyPress-Timestamp"]),
            )
        )
        # Expired timestamp outside tolerance fails replay check
        self.assertFalse(
            webhook_dispatcher.verify_webhook_signature(
                secret="super-webhook-secret",
                raw_body=captured["body"],
                timestamp=hdrs["X-PolyPress-Timestamp"],
                delivery_id=hdrs["X-PolyPress-Delivery-Id"],
                signature_header=hdrs["X-PolyPress-Signature-256"],
                tolerance_seconds=300,
                now_ts=int(hdrs["X-PolyPress-Timestamp"]) + 600,
            )
        )

        # Pre-Flight Deliverability Linter endpoint checks
        client = TestClient(main_mod.app)
        hdr1 = self._auth_headers("admin1@alpha.example.org")
        big_padding = "A" * (105 * 1024)
        bad_html = (
            f'<p>{big_padding}</p>'
            '<script>alert(1)</script>'
            '<img src="http://example.com/img.png">'
            '<a href="javascript:alert(1)">Bad</a>'
            '<a href="https://example.com/test">Placeholder</a>'
            '{% if tag contains "VIP" %}<p>Hi {{unknown_field'
        )
        res_lint = client.post(
            f"/api/campaigns/{ids['camp1']}/lint",
            headers=hdr1,
            json={
                "subject": "No Subject",
                "preheader": "",
                "body_html": bad_html,
                "check_links": False,
            },
        )
        self.assertEqual(res_lint.status_code, 200)
        lint = res_lint.json()
        self.assertEqual(lint["status"], "fail")
        self.assertGreater(lint["html_size_kb"], 102)
        by_id = {c["id"]: c for c in lint["checks"]}
        self.assertEqual(by_id["gmail_clip_size"]["severity"], "error")
        self.assertEqual(by_id["unsubscribe_link"]["severity"], "error")
        self.assertEqual(by_id["link_integrity"]["severity"], "error")
        self.assertEqual(by_id["subject_line"]["severity"], "error")
        self.assertEqual(by_id["unsafe_html_tags"]["severity"], "error")
        self.assertEqual(by_id["template_syntax"]["severity"], "error")
        self.assertEqual(by_id["image_alt_and_ratio"]["severity"], "warning")

        # Clean campaign passes lint
        res_clean = client.post(f"/api/campaigns/{ids['camp1']}/lint", headers=hdr1, json={"check_links": False})
        self.assertEqual(res_clean.status_code, 200)
        self.assertEqual(res_clean.json()["status"], "pass")

    def test_15_crypto_ssrf_sanitizer_and_zip_hardening(self):
        import ipaddress
        from cryptography.fernet import Fernet
        import requests
        import socket

        # 1. File key creation permissions, trailing fallback decryption, and fail-closed error
        orig_master = os.environ.get("POLYPRESS_MASTER_KEY")
        with tempfile.TemporaryDirectory() as key_tmp:
            key_path = os.path.join(key_tmp, ".polypress_master.key")
            try:
                os.environ.pop("POLYPRESS_MASTER_KEY", None)
                with patch("crypto_utils._resolve_master_key_file", return_value=key_path):
                    crypto_utils.reset_crypto_cache()
                    ct_file = crypto_utils.encrypt_secret("vault-secret")
                    self.assertTrue(crypto_utils.is_encrypted(ct_file))
                    self.assertEqual(os.stat(key_path).st_mode & 0o777, 0o600)

                    # Setting env key retains file key as trailing fallback in MultiFernet
                    os.environ["POLYPRESS_MASTER_KEY"] = Fernet.generate_key().decode("ascii")
                    crypto_utils.reset_crypto_cache()
                    self.assertEqual(crypto_utils.decrypt_secret(ct_file), "vault-secret")

                # Unwritable/impossible file key path fails closed instead of falling back to ephemeral key
                os.environ.pop("POLYPRESS_MASTER_KEY", None)
                blocking_file = os.path.join(key_tmp, "not_a_dir")
                with open(blocking_file, "wb") as fh:
                    fh.write(b"x")
                with patch("crypto_utils._resolve_master_key_file", return_value=os.path.join(blocking_file, "sub.key")):
                    crypto_utils.reset_crypto_cache()
                    with self.assertRaises(RuntimeError):
                        crypto_utils.encrypt_secret("must-fail")
            finally:
                if orig_master is not None:
                    os.environ["POLYPRESS_MASTER_KEY"] = orig_master
                else:
                    os.environ.pop("POLYPRESS_MASTER_KEY", None)
                crypto_utils.reset_crypto_cache()

        # 2. SSRF blocking on unspecified/CGNAT/metadata/6to4 IPs and redirect-to-loopback
        for bad_ip in ("0.0.0.0", "100.64.0.1", "100.100.100.200", "2002:7f00:0001::1", "169.254.169.254"):
            is_ok, _reason = security_utils._check_ip_safety(ipaddress.ip_address(bad_ip), False, False)
            self.assertFalse(is_ok, f"Expected blocked IP: {bad_ip}")
        self.assertTrue(security_utils._check_ip_safety(ipaddress.ip_address("93.184.216.34"), False, False)[0])

        redir_resp = requests.Response()
        redir_resp.status_code = 302
        redir_resp.headers["Location"] = "http://127.0.0.1/admin"
        redir_resp.raw = io.BytesIO(b"")
        with patch("security_utils.socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]), \
             patch("requests.get", return_value=redir_resp):
            with self.assertRaises(ValueError):
                security_utils.safe_http_request(requests.get, "https://example.com/start", allow_redirects=True)

        # 3. Custom HTML sanitizer strips self-closing script, escapes raw <, sanitizes <style>
        dirty = (
            '<p>Ratio 1 < 5</p><script/>alert(1)'
            '<style>@import url("https://evil.test/a.css"); body { background: url("javascript:alert(1)"); color: green; }</style>'
        )
        sanitized = security_utils.sanitize_custom_page_html(dirty)
        self.assertNotIn("<script", sanitized.lower())
        self.assertIn("&lt; 5", sanitized)
        self.assertNotIn("evil.test", sanitized.lower())
        self.assertNotIn("@import", sanitized.lower())
        self.assertIn("background: none", sanitized.lower())
        self.assertIn("color: green", sanitized)

        # 4. safe_extract_zip allows "." directory entry and rejects "../evil.txt"
        with tempfile.TemporaryDirectory() as zip_tmp:
            good_zip = os.path.join(zip_tmp, "good.zip")
            out_dir = os.path.join(zip_tmp, "out")
            os.makedirs(out_dir, exist_ok=True)
            with zipfile.ZipFile(good_zip, "w") as zf:
                zf.writestr("./", b"")
                zf.writestr("ok.txt", b"hello")
            security_utils.safe_extract_zip(good_zip, out_dir)
            self.assertTrue(os.path.isfile(os.path.join(out_dir, "ok.txt")))

            bad_zip = os.path.join(zip_tmp, "bad.zip")
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("../evil.txt", b"pwn")
            with self.assertRaises(ValueError):
                security_utils.safe_extract_zip(bad_zip, out_dir)

    def test_16_auth_revocation_totp_reset_branding_and_user_roles(self):
        import hmac as _hmac
        import hashlib as _hashlib
        import struct as _struct
        import base64 as _base64

        def _make_totp(secret: str) -> str:
            key = _base64.b32decode(secret.upper() + "=" * ((8 - len(secret) % 8) % 8))
            step = int(time.time()) // 30
            dig = _hmac.new(key, _struct.pack(">Q", step), _hashlib.sha1).digest()
            off = dig[-1] & 0x0F
            code = (_struct.unpack(">I", dig[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000
            return f"{code:06d}"

        ids = self._seed_two_tenants()
        db = db_mod.SessionLocal()
        try:
            u1 = db.query(db_mod.User).filter(db_mod.User.email == "admin1@alpha.example.org").first()
            u2 = db.query(db_mod.User).filter(db_mod.User.email == "admin2@beta.example.org").first()
            u1.password_hash = auth.hash_password("AlphaSecret!123")
            u2.password_hash = auth.hash_password("BetaSecret!123")
            oidc_user = db_mod.User(
                email="oidc1@alpha.example.org",
                name="OIDC User",
                auth_type="oidc",
                role="tenant_user",
                tenant_id=ids["t1"],
                allowed_tenants=[ids["t1"]],
                is_active=True,
            )
            pending_user = db_mod.User(
                email="pending1@alpha.example.org",
                name="Pending User",
                auth_type="local",
                password_hash=auth.hash_password("PendSecret!123"),
                role="pending",
                tenant_id=ids["t1"],
                allowed_tenants=[ids["t1"]],
                is_active=True,
            )
            db.add_all([oidc_user, pending_user])
            db.commit()
            db.refresh(oidc_user)
            db.refresh(pending_user)
            oidc_id, pending_id = oidc_user.id, pending_user.id
        finally:
            db.close()

        client = TestClient(main_mod.app)
        # 1. Login user-enumeration oracle check: unknown vs wrong password have identical 401 message
        r_unk = client.post("/api/auth/login", json={"email": "nobody-here@alpha.example.org", "password": "wrong"})
        r_bad = client.post("/api/auth/login", json={"email": "admin1@alpha.example.org", "password": "wrong"})
        self.assertEqual(r_unk.status_code, 401)
        self.assertEqual(r_bad.status_code, 401)
        self.assertEqual(r_unk.json()["detail"], r_bad.json()["detail"])

        # 2. Password change rotates JWT and revokes prior JWT via token_version
        r_login = client.post("/api/auth/login", json={"email": "admin1@alpha.example.org", "password": "AlphaSecret!123"})
        self.assertEqual(r_login.status_code, 200)
        tok1 = r_login.json()["access_token"]
        bearer_only = TestClient(main_mod.app)
        r_pw = bearer_only.put(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {tok1}", "X-Requested-With": "PolyPress-SPA"},
            json={"name": "Admin One", "current_password": "AlphaSecret!123", "password": "NewAlphaSecret!456"},
        )
        self.assertEqual(r_pw.status_code, 200)
        tok2 = r_pw.json().get("access_token")
        self.assertTrue(tok2)
        self.assertNotEqual(tok1, tok2)
        # Prior token must be rejected
        fresh_check = TestClient(main_mod.app)
        self.assertEqual(fresh_check.get("/api/auth/me", headers={"Authorization": f"Bearer {tok1}"}).status_code, 401)
        self.assertEqual(fresh_check.get("/api/auth/me", headers={"Authorization": f"Bearer {tok2}"}).status_code, 200)

        # Logout revokes tok2
        r_out = fresh_check.post(
            "/api/auth/logout",
            headers={"Authorization": f"Bearer {tok2}", "X-Requested-With": "PolyPress-SPA"},
        )
        self.assertEqual(r_out.status_code, 200)
        fresh_after_logout = TestClient(main_mod.app)
        self.assertEqual(fresh_after_logout.get("/api/auth/me", headers={"Authorization": f"Bearer {tok2}"}).status_code, 401)

        # 3. TOTP enable requires current_password + blocks overwrite; disable rate-limits failures
        hdr2 = self._auth_headers("admin2@beta.example.org")
        r_setup = client.post("/api/auth/totp/setup", headers=hdr2)
        self.assertEqual(r_setup.status_code, 200)
        secret = r_setup.json()["secret"]
        code_ok = _make_totp(secret)
        self.assertEqual(
            client.post("/api/auth/totp/enable", headers=hdr2, json={"secret": secret, "code": code_ok, "current_password": "wrong"}).status_code,
            401,
        )
        self.assertEqual(
            client.post("/api/auth/totp/enable", headers=hdr2, json={"secret": secret, "code": code_ok, "current_password": "BetaSecret!123"}).status_code,
            200,
        )
        # Attempting to overwrite active TOTP fails
        self.assertEqual(
            client.post("/api/auth/totp/enable", headers=hdr2, json={"secret": auth.generate_totp_secret(), "code": code_ok, "current_password": "BetaSecret!123"}).status_code,
            400,
        )
        try:
            statuses = [
                client.post("/api/auth/totp/disable", headers=hdr2, json={"code": "000000"}).status_code
                for _ in range(12)
            ]
            self.assertIn(429, statuses)
        finally:
            security_utils.totp_rate_limiter._events.clear()

        # 4. Password reset stores hashed token (not plaintext) and succeeds on raw token submit
        with patch("sending_worker.send_transactional_email_by_tenant_id"):
            r_fp = client.post("/api/auth/forgot-password", json={"email": "admin2@beta.example.org"})
            self.assertEqual(r_fp.status_code, 200)
        db = db_mod.SessionLocal()
        try:
            u2_ref = db.query(db_mod.User).filter(db_mod.User.email == "admin2@beta.example.org").first()
            stored_hash = u2_ref.password_reset_token
            self.assertTrue(stored_hash and len(stored_hash) == 64)
            raw_reset = "test-raw-reset-token-12345"
            u2_ref.password_reset_token = auth.hash_reset_token(raw_reset)
            u2_ref.password_reset_expires_at = db_mod.utcnow() + timedelta(minutes=30)
            db.commit()
        finally:
            db.close()
        r_rp = client.post("/api/auth/reset-password", json={"token": raw_reset, "password": "ResetStrongPass!99"})
        self.assertEqual(r_rp.status_code, 200)

        # 5. Branding logo upload magic-byte rejection & size cap
        hdr_super = self._auth_headers("super@example.org")
        r_fake_png = client.post(
            "/api/auth/branding/logo",
            headers=hdr_super,
            files={"file": ("logo.png", b"<html><script>alert(1)</script></html>", "image/png")},
        )
        self.assertEqual(r_fake_png.status_code, 400)
        r_big = client.post(
            "/api/auth/branding/logo",
            headers=hdr_super,
            files={"file": ("big.png", b"\x89PNG\r\n\x1a\n" + b"0" * (2 * 1024 * 1024 + 64), "image/png")},
        )
        self.assertEqual(r_big.status_code, 413)

        # 6. User management: block OIDC->local downgrade, allow pending approval & self is_active=True
        hdr1_tok = TestClient(main_mod.app).post(
            "/api/auth/login",
            json={"email": "admin1@alpha.example.org", "password": "NewAlphaSecret!456"},
        ).json()["access_token"]
        hdr1 = {"Authorization": f"Bearer {hdr1_tok}"}
        r_oidc_down = client.put(
            f"/api/admin/users/{oidc_id}",
            headers=hdr1,
            json={"auth_type": "local", "password": "SneakyPassword!1"},
        )
        self.assertEqual(r_oidc_down.status_code, 403)
        r_pend = client.put(
            f"/api/admin/users/{pending_id}",
            headers=hdr1,
            json={"role": "tenant_user"},
        )
        self.assertEqual(r_pend.status_code, 200)
        db = db_mod.SessionLocal()
        try:
            super_id = db.query(db_mod.User).filter(db_mod.User.email == "super@example.org").first().id
        finally:
            db.close()
        r_self = client.put(
            f"/api/admin/users/{super_id}",
            headers=hdr_super,
            json={"name": "Super Admin Renamed", "is_active": True},
        )
        self.assertEqual(r_self.status_code, 200)
        r_self_deactivate = client.put(
            f"/api/admin/users/{super_id}",
            headers=hdr_super,
            json={"is_active": False},
        )
        self.assertEqual(r_self_deactivate.status_code, 400)

    def test_17_workers_linter_ntp_and_ua_hardening(self):
        import ntp_sync
        import deliverability_linter
        import location_helper
        import struct as _struct

        # 1. NTP packet validation (LI=3 unsynchronized rejected; >30d drift rejected)
        bad_li_pkt = _struct.pack("!12I", (3 << 30) | (4 << 27) | (4 << 24) | (2 << 16), 0, 0, 0, 0, 0, 0, 0, 0, 0, 3_900_000_000, 0)
        sock_mock = MagicMock()
        sock_mock.recvfrom.return_value = (bad_li_pkt, ("time.example.org", 123))
        with patch("ntp_sync.socket.socket", return_value=sock_mock):
            self.assertIsNone(ntp_sync.query_ntp_server("time.example.org"))

        implausible_ts = int(time.time()) + 2208988800 + ntp_sync.MAX_NTP_DRIFT_SECONDS + 3600
        huge_drift_pkt = _struct.pack("!12I", (0 << 30) | (4 << 27) | (4 << 24) | (2 << 16), 0, 0, 0, 0, 0, 0, 0, 0, 0, implausible_ts, 0)
        sock_mock.recvfrom.return_value = (huge_drift_pkt, ("time.example.org", 123))
        with patch("ntp_sync.socket.socket", return_value=sock_mock):
            self.assertIsNone(ntp_sync.query_ntp_server("time.example.org"))

        # 2. sending_worker: html_to_text, parse_smtp_exception, pooled SMTPResponseException non-retry, paused preservation & multi-tenant round-robin
        txt = sending_worker.html_to_text("<style>.x{color:red}</style><script>bad()</script><p>Hello &amp; welcome</p>")
        self.assertNotIn("color:red", txt)
        self.assertNotIn("bad()", txt)
        self.assertIn("Hello & welcome", txt)

        for auth_exc in (
            smtplib.SMTPAuthenticationError(535, b"5.7.8 Auth failed"),
            smtplib.SMTPHeloError(501, b"Invalid HELO"),
            smtplib.SMTPNotSupportedError("STARTTLS unsupported"),
        ):
            is_hard, _code, _msg, is_rec = sending_worker.parse_smtp_exception(auth_exc)
            self.assertFalse(is_hard)
            self.assertFalse(is_rec)

        is_transient_p, code_p, _msg_p, is_rec_p = sending_worker.parse_smtp_exception(
            smtplib.SMTPDataError(550, b"5.1.1 <nouser@example.org>: Recipient address rejected")
        )
        self.assertFalse(is_transient_p)
        self.assertEqual(code_p, 550)
        self.assertTrue(is_rec_p)

        ids = self._seed_two_tenants()
        db = db_mod.SessionLocal()
        try:
            t1 = db.query(db_mod.Tenant).filter(db_mod.Tenant.id == ids["t1"]).first()
            t1.smtp_host = "mail.alpha.example.org"
            t1.smtp_port = 587
            t1.direct_send = False
            paused_camp = db_mod.Campaign(
                tenant_id=ids["t1"], list_id=ids["list1"], name="Paused", subject="Sub",
                body_html="<p>Paused</p>", status="paused",
            )
            sending_camp = db_mod.Campaign(
                tenant_id=ids["t1"], list_id=ids["list1"], name="Sending", subject="Sub",
                body_html="<p>Sending</p>", status="sending",
            )
            t2_camp = db_mod.Campaign(
                tenant_id=ids["t2"], list_id=ids["list2"], name="BetaSending", subject="Sub2",
                body_html="<p>Beta</p>", status="sending",
            )
            db.add_all([paused_camp, sending_camp, t2_camp])
            db.commit()
            db.refresh(paused_camp)
            db.refresh(sending_camp)
            db.refresh(t2_camp)

            old_dt = db_mod.utcnow() - timedelta(days=5)
            q_paused = db_mod.QueueItem(
                tenant_id=ids["t1"], campaign_id=paused_camp.id, subscriber_id=ids["sub1"],
                email="alice@example.net", subject="Paused", status="pending", created_at=old_dt,
            )
            q_expired = db_mod.QueueItem(
                tenant_id=ids["t1"], campaign_id=sending_camp.id, subscriber_id=ids["sub1"],
                email="alice@example.net", subject="Expired", status="pending", created_at=old_dt,
            )
            # 1 item for pooled SMTP test
            q_pool = db_mod.QueueItem(
                tenant_id=ids["t1"], campaign_id=sending_camp.id, subscriber_id=ids["sub1"],
                email="alice@example.net", subject="PoolTest", status="sending",
            )
            # Round-robin fairness test items: 4 in tenant1, 2 in tenant2 with max_global_sending_threads=2
            gs = db.query(db_mod.GlobalSettings).first()
            gs.max_global_sending_threads = 2
            db.add_all([q_paused, q_expired, q_pool])
            db.commit()
            sending_worker.invalidate_global_settings_cache()
            db.refresh(q_paused)
            db.refresh(q_expired)
            db.refresh(q_pool)
            q_paused_id, q_expired_id, q_pool_id = q_paused.id, q_expired.id, q_pool.id
            sending_camp_id, t2_camp_id = sending_camp.id, t2_camp.id
        finally:
            db.close()

        # Pooled connection raising SMTPResponseException must NOT reconnect or double-send
        mock_srv = MagicMock()
        mock_srv.sendmail.side_effect = smtplib.SMTPResponseException(554, b"5.7.1 Relay access denied")
        with patch("sending_worker.is_safe_mail_host", return_value=(True, "ok")), \
             patch("sending_worker.get_pooled_smtp", return_value=mock_srv) as m_pool, \
             patch("sending_worker.smtplib.SMTP") as m_fresh_smtp:
            sending_worker.deliver_item_task(q_pool_id, True, ids["t1"], "example.net")
        self.assertEqual(m_pool.call_count, 1)
        self.assertEqual(mock_srv.sendmail.call_count, 1)
        self.assertEqual(m_fresh_smtp.call_count, 0)

        # 3-day expiry sweep fails old item on active campaign while preserving paused campaign item
        # plus round-robin picks items fairly across Tenant 1 and Tenant 2
        past_attempt = db_mod.utcnow() - timedelta(seconds=5)
        db = db_mod.SessionLocal()
        try:
            for i in range(4):
                db.add(db_mod.QueueItem(
                    tenant_id=ids["t1"], campaign_id=sending_camp_id, subscriber_id=ids["sub1"],
                    email=f"t1_{i}@example.net", subject="RR1", status="pending", next_attempt=past_attempt,
                ))
            for i in range(2):
                db.add(db_mod.QueueItem(
                    tenant_id=ids["t2"], campaign_id=t2_camp_id, subscriber_id=ids["sub2"],
                    email=f"t2_{i}@example.net", subject="RR2", status="pending", next_attempt=past_attempt,
                ))
            db.commit()
        finally:
            db.close()

        submitted_tenants = []
        fake_future = MagicMock()
        with sending_worker.active_threads_lock:
            sending_worker.active_threads.clear()
        with sending_worker.domain_active_threads_lock:
            sending_worker.domain_active_threads.clear()
        with sending_worker._rate_limiters_lock:
            sending_worker.rate_limiters.clear()
        try:
            with patch.object(sending_worker.executor, "submit", side_effect=lambda fn, iid, u, tid, dom: submitted_tenants.append(tid) or fake_future):
                sending_worker._process_queue_tick_sync(last_expiry_check=0.0)
        finally:
            with sending_worker.active_threads_lock:
                sending_worker.active_threads.clear()
            with sending_worker.domain_active_threads_lock:
                sending_worker.domain_active_threads.clear()
            with sending_worker._rate_limiters_lock:
                sending_worker.rate_limiters.clear()
            sending_worker.invalidate_global_settings_cache()

        self.assertIn(ids["t1"], submitted_tenants)
        self.assertIn(ids["t2"], submitted_tenants)

        db = db_mod.SessionLocal()
        try:
            self.assertEqual(db.query(db_mod.QueueItem).filter(db_mod.QueueItem.id == q_paused_id).first().status, "pending")
            self.assertEqual(db.query(db_mod.QueueItem).filter(db_mod.QueueItem.id == q_expired_id).first().status, "failed")
        finally:
            db.close()

        # 3. bounce_worker: multipart DSN 5.1.1 hard bounce vs delayed / OOO / not-spam
        def _report_bytes(report_type: str, part_ctype: str, block: str) -> bytes:
            return (
                b"From: MAILER-DAEMON@mx.example.net\r\n"
                b"Subject: Delivery Report\r\n"
                b"MIME-Version: 1.0\r\n"
                + f'Content-Type: multipart/report; report-type={report_type}; boundary="repb"\r\n\r\n'.encode("ascii")
                + b"--repb\r\nContent-Type: text/plain\r\n\r\nNotice.\r\n"
                + f"--repb\r\nContent-Type: {part_ctype}\r\n\r\n".encode("ascii")
                + block.encode("utf-8")
                + b"\r\n--repb--\r\n"
            )

        info_hard = bounce_worker.parse_bounce_report(
            _report_bytes(
                "delivery-status",
                "message/delivery-status",
                "Action: failed\r\nStatus: 5.1.1\r\nDiagnostic-Code: smtp; 550 5.1.1 User unknown\r\nFinal-Recipient: rfc822; alice@example.net\r\n",
            ),
            expected_tenant_id=ids["t1"],
        )
        self.assertFalse(info_hard["ignore"])
        self.assertEqual(info_hard["dsn_action"], "failed")

        info_delay = bounce_worker.parse_bounce_report(
            _report_bytes(
                "delivery-status",
                "message/delivery-status",
                "Action: delayed\r\nStatus: 4.2.2\r\nFinal-Recipient: rfc822; alice@example.net\r\n",
            ),
            expected_tenant_id=ids["t1"],
        )
        self.assertTrue(info_delay["ignore"])

        ooo_msg = MIMEText("I am currently out of the office on vacation until Monday.")
        ooo_msg["Subject"] = "Automatic reply: Newsletter"
        ooo_msg["Auto-Submitted"] = "auto-replied"
        info_ooo = bounce_worker.parse_bounce_report(ooo_msg.as_bytes(), expected_tenant_id=ids["t1"])
        self.assertTrue(info_ooo["ignore"])

        info_arf = bounce_worker.parse_bounce_report(
            _report_bytes(
                "feedback-report",
                "message/feedback-report",
                "Feedback-Type: not-spam\r\nUser-Agent: Test/1.0\r\n",
            ),
            expected_tenant_id=ids["t1"],
        )
        self.assertTrue(info_arf["ignore"])

        # 4. automation_worker: depth cap & trigger_automations_on_list_join_bulk & draft campaign skipped
        deep_nodes = [{"id": "leaf", "type": "wait"}]
        for depth_i in range(automation_worker.MAX_FLOW_DEPTH + 5):
            deep_nodes = [{"id": f"cond_{depth_i}", "type": "condition", "true_nodes": deep_nodes, "false_nodes": []}]
        self.assertEqual(automation_worker.find_node_and_parent(deep_nodes, "leaf"), (None, None))

        db = db_mod.SessionLocal()
        try:
            draft_camp = db.query(db_mod.Campaign).filter(db_mod.Campaign.id == ids["camp1"]).first()
            draft_camp.status = "draft"
            flow = db_mod.AutomationFlow(
                tenant_id=ids["t1"],
                name="Welcome Flow",
                is_active=True,
                flow_data={
                    "trigger": {"list_id": ids["list1"]},
                    "nodes": [{"id": "send_1", "type": "action_send_email", "config": {"campaign_id": ids["camp1"]}}],
                },
            )
            db.add(flow)
            db.commit()
            db.refresh(flow)
            s1 = db.query(db_mod.Subscriber).filter(db_mod.Subscriber.id == ids["sub1"]).first()
            s1b = db.query(db_mod.Subscriber).filter(db_mod.Subscriber.id == ids["sub1b"]).first()
            enrolled = automation_worker.trigger_automations_on_list_join_bulk(db, [s1, s1b], ids["list1"])
            self.assertEqual(enrolled, 2)
            # Tick runs; draft campaign must NOT be enqueued
            automation_worker._process_automation_states_tick_sync()
            enqueued_for_draft = db.query(db_mod.QueueItem).filter(db_mod.QueueItem.campaign_id == ids["camp1"], db_mod.QueueItem.email == s1b.email).count()
            self.assertEqual(enqueued_for_draft, 0)
        finally:
            db.close()

        # 5. webhook_dispatcher: live sub.url + transient DNS retry + 4096-byte response truncation
        db = db_mod.SessionLocal()
        try:
            wh = db_mod.WebhookSubscription(tenant_id=ids["t1"], url="https://old.example.org/hook", events=["*"], secret="sec", active=True)
            db.add(wh)
            db.commit()
            db.refresh(wh)
            delivery = db_mod.WebhookDelivery(
                tenant_id=ids["t1"], subscription_id=wh.id, event_type="email.open",
                target_url="https://old.example.org/hook", payload_json='{"e":"email.open"}',
                delivery_id="deliv-live-url", status="pending", attempts=0, max_attempts=6,
            )
            wh.url = "https://updated.example.org/hook"
            db.add(delivery)
            db.commit()
            db.refresh(delivery)
            d_pk = delivery.id
        finally:
            db.close()

        posted_urls = []
        long_err_resp = MagicMock()
        long_err_resp.status_code = 500
        long_err_resp.headers = {}
        long_err_resp.text = "X" * 8000
        long_err_resp.iter_content.return_value = [b"X" * 8000]
        self.assertEqual(len(webhook_dispatcher._read_response_snippet(long_err_resp, max_bytes=4096)), 4096)

        with patch(
            "webhook_dispatcher._post_with_ssrf_guard",
            side_effect=lambda u, b, h: (posted_urls.append(u) or (long_err_resp, None, False)),
        ):
            webhook_dispatcher.deliver_webhook_row(d_pk)
        self.assertEqual(posted_urls, ["https://updated.example.org/hook"])
        db = db_mod.SessionLocal()
        try:
            d_after = db.query(db_mod.WebhookDelivery).filter(db_mod.WebhookDelivery.id == d_pk).first()
            self.assertEqual(d_after.status, "pending")
            self.assertEqual(d_after.attempts, 1)
            self.assertEqual(d_after.last_status_code, 500)
            self.assertLessEqual(len(d_after.last_error or ""), 1000)

            with patch(
                "webhook_dispatcher._post_with_ssrf_guard",
                return_value=(None, "Temporary DNS resolution failure", True),
            ):
                webhook_dispatcher.deliver_webhook_row(d_pk)
            db.refresh(d_after)
            self.assertEqual(d_after.status, "pending")
            self.assertEqual(d_after.attempts, 2)
        finally:
            db.close()

        # 6. deliverability_linter: CSS `}}` inside <style> and `<a href="#top">` pass without false positives
        db = db_mod.SessionLocal()
        try:
            c1 = db.query(db_mod.Campaign).filter(db_mod.Campaign.id == ids["camp1"]).first()
            t1 = db.query(db_mod.Tenant).filter(db_mod.Tenant.id == ids["t1"]).first()
            gs = db.query(db_mod.GlobalSettings).first()
            lint_res = deliverability_linter.lint_campaign_content(
                c1, t1, gs, db,
                override_payload={
                    "subject": "Real Newsletter Update",
                    "body_html": '<style>.btn{{color:#fff;}}</style><a href="#top">Top</a><a href="https://example.org/ok">Read</a><a href="https://alpha.example.org/api/embed/unsubscribe/1/1">Unsubscribe</a>',
                },
                check_links=False,
            )
            by_id = {c["id"]: c for c in lint_res["checks"]}
            self.assertEqual(by_id["template_syntax"]["severity"], "pass")
            self.assertEqual(by_id["link_integrity"]["severity"], "pass")
        finally:
            db.close()

        # 7. location_helper Edge UA detection
        os_edge, client_edge = location_helper.parse_user_agent(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.2210.91"
        )
        self.assertEqual(os_edge, "Windows")
        self.assertIn("Edge", client_edge)

    def test_18_fk_cascades_headers_backup_csv_and_schema_bypass(self):
        from sqlalchemy import event, text
        from routes import update_routes

        ids = self._seed_two_tenants()
        # 1. FK cascade deletion verification with PRAGMA foreign_keys = ON
        db = db_mod.SessionLocal()
        try:
            db.execute(text("PRAGMA foreign_keys = ON"))
            wh = db_mod.WebhookSubscription(tenant_id=ids["t1"], url="https://alpha.example.org/h", events=["*"], secret="s", active=True)
            db.add(wh)
            db.commit()
            db.refresh(wh)
            deliv = db_mod.WebhookDelivery(
                tenant_id=ids["t1"], subscription_id=wh.id, event_type="email.sent",
                target_url=wh.url, payload_json="{}", delivery_id="fk-d-1", status="pending",
            )
            flow = db_mod.AutomationFlow(tenant_id=ids["t1"], name="FKFlow", is_active=True, flow_data={"trigger": {"list_id": ids["list1"]}, "nodes": []})
            db.add_all([deliv, flow])
            db.commit()
            db.refresh(flow)
            state = db_mod.AutomationState(tenant_id=ids["t1"], flow_id=flow.id, subscriber_id=ids["sub1"], status="active")
            log = db_mod.AutomationLog(tenant_id=ids["t1"], flow_id=flow.id, subscriber_id=ids["sub1"], node_id="n1", node_type="action", action_taken="executed", details="ok")
            db.add_all([state, log])
            db.commit()
            wh_id, flow_id = wh.id, flow.id
        finally:
            db.close()

        client = TestClient(main_mod.app)
        hdr_super = self._auth_headers("super@example.org")
        hdr1 = self._auth_headers("admin1@alpha.example.org")

        # TestClient endpoints delete child records safely without orphan errors
        def _enable_fk(dbapi_conn, _conn_rec):
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys = ON")
            cur.close()

        event.listen(db_mod.engine, "connect", _enable_fk)
        try:
            self.assertEqual(client.delete(f"/api/developer/webhooks/{wh_id}", headers=hdr1).status_code, 200)
            self.assertEqual(client.delete(f"/api/automations/{flow_id}", headers=hdr1).status_code, 200)
            self.assertEqual(client.delete(f"/api/lists/{ids['list1']}/subscribers/{ids['sub1']}", headers=hdr1).status_code, 200)
            self.assertEqual(client.delete(f"/api/campaigns/{ids['camp1']}", headers=hdr1).status_code, 200)
            self.assertEqual(client.delete(f"/api/lists/{ids['list1']}", headers=hdr1).status_code, 200)
            self.assertEqual(client.delete(f"/api/tenants/{ids['t1']}", headers=hdr_super).status_code, 200)
        finally:
            event.remove(db_mod.engine, "connect", _enable_fk)

        # 2. Security headers on normal routes & frame embedding allowed on /api/embed/
        r_api = client.get("/api/auth/public-settings")
        self.assertEqual(r_api.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(r_api.headers.get("x-frame-options"), "DENY")
        self.assertIn("referrer-policy", r_api.headers)
        r_embed = client.get(f"/api/embed/subscribe/{ids['list2']}")
        self.assertIsNone(r_embed.headers.get("x-frame-options"))

        # 3. Backup traversal filename rejected & corrupt restore archive rejected
        self.assertIn(
            client.get("/api/admin/backups/download/..%2Fpolypress.db", headers=hdr_super).status_code,
            (400, 404),
        )
        r_bad_zip = client.post(
            "/api/admin/backups/restore",
            headers=hdr_super,
            files={"file": ("corrupt.zip", b"not-a-valid-zip", "application/zip")},
        )
        self.assertEqual(r_bad_zip.status_code, 400)

        # 4. List CSV import handles UTF-8 BOM + ragged rows cleanly
        csv_bytes = "\ufeffemail,name,company\nbob@beta.example.org,Bob\ncarol@beta.example.org,Carol,Acme,ExtraCol\n".encode("utf-8")
        r_csv = client.post(
            f"/api/lists/{ids['list2']}/import",
            headers=self._auth_headers("admin2@beta.example.org"),
            data={"mapping": json.dumps({"email": "email", "name": "name", "custom_fields": {"company": "company"}})},
            files={"file": ("bom.csv", csv_bytes, "text/csv")},
        )
        self.assertEqual(r_csv.status_code, 200)
        db = db_mod.SessionLocal()
        try:
            bob = db.query(db_mod.Subscriber).filter(db_mod.Subscriber.email == "bob@beta.example.org").first()
            carol = db.query(db_mod.Subscriber).filter(db_mod.Subscriber.email == "carol@beta.example.org").first()
            self.assertIsNotNone(bob)
            self.assertIsNotNone(carol)
            self.assertEqual((carol.custom_data or {}).get("company"), "Acme")
        finally:
            db.close()

        # 5. Schema bypass updates both main and history DB schema versions
        db = db_mod.SessionLocal()
        try:
            u_sup = db.query(db_mod.User).filter(db_mod.User.email == "super@example.org").first()
            u_sup.password_hash = auth.hash_password("SuperBypass!123")
            u_sup.totp_enabled = False
            u_sup.totp_secret = None
            db.commit()
        finally:
            db.close()
        with db_mod.engine.begin() as conn:
            conn.execute(text("UPDATE global_settings SET schema_version = 99"))
        with db_mod.history_engine.begin() as hconn:
            hconn.execute(text("UPDATE history_settings SET schema_version = 99"))
        db_mod.SCHEMA_MISMATCH = True
        with patch("routes.update_routes.schedule_restart"):
            r_bypass = client.post(
                "/api/admin/update/bypass-schema-check",
                json={"email": "super@example.org", "password": "SuperBypass!123"},
            )
        self.assertEqual(r_bypass.status_code, 200)
        with db_mod.engine.connect() as conn:
            self.assertEqual(conn.execute(text("SELECT schema_version FROM global_settings")).scalar(), db_mod.CURRENT_SCHEMA_VERSION)
        with db_mod.history_engine.connect() as hconn:
            self.assertEqual(hconn.execute(text("SELECT schema_version FROM history_settings")).scalar(), db_mod.CURRENT_HISTORY_SCHEMA_VERSION)


    # 19. Nested {% if %} blocks resolve at any depth in the real renderer
    def test_19_nested_conditionals_in_render_email_template(self):
        def render(tags, tmpl, subscriber_id=55):
            sub = db_mod.Subscriber(id=55, email="a@example.net", name="Ann", tags=tags,
                                    custom_data={"plan": "pro"})
            out = campaign_routes.render_email_template(
                body_html=tmpl, subscriber=sub, tracking_domain="https://mail.example.org",
                campaign_id=10, subscriber_id=subscriber_id,
            )
            # drop the open-tracking pixel the renderer appends
            return re.sub(r'<img src="https://mail\.example\.org/api/track/open/[^>]*>', "", out)

        nested = (
            '{% if tag contains "vip" %}<b>VIP</b>'
            '{% if plan == "pro" %}<i>pro</i>{% if name == "Ann" %}<u>Ann</u>{% endif %}{% endif %}'
            '<em>end-vip</em>{% endif %}<p>always</p>'
        )
        self.assertEqual(render(["vip"], nested), "<b>VIP</b><i>pro</i><u>Ann</u><em>end-vip</em><p>always</p>")
        self.assertEqual(render([], nested), "<p>always</p>")

        # Sibling blocks next to a nested block
        sibs = '{% if tag contains "a" %}A{% if tag contains "b" %}B{% endif %}{% endif %}|{% if tag contains "b" %}b{% endif %}'
        self.assertEqual(render(["a", "b"], sibs), "AB|b")
        self.assertEqual(render(["b"], sibs), "|b")
        self.assertEqual(render(["a"], sibs), "A|")

        # More than the old ten-level limit
        deep = '{% if true %}' * 12 + "core" + "{% endif %}" * 12
        self.assertEqual(render([], deep), "core")

        # Unbalanced input renders without raising and leaves no template tags behind
        for broken in ('{% if true %}x', 'x{% endif %}y', '{% if true %}a{% if false_cond %}b'):
            out = render([], broken)
            self.assertNotIn("{%", out)

        # A preview-visible conditional wrapping another conditional keeps both blocks
        wrapped = ('<!-- start_conditional preview_visible="true" -->{% if tag contains "x" %}'
                   '[{% if tag contains "y" %}Y{% endif %}]{% endif %}')
        self.assertEqual(render([], wrapped, subscriber_id=0).replace("<!-- start_conditional preview_visible=\"true\" -->", ""), "[]")

    def test_20_legacy_unsub_get_no_hmac_oracle_and_csp(self):
        ids = self._seed_two_tenants()
        db = db_mod.SessionLocal()
        try:
            gs = db.query(db_mod.GlobalSettings).first()
            gs.legacy_unsub_cutoff_campaign_id = ids["camp1"]
            db.commit()
        finally:
            db.close()

        client = TestClient(main_mod.app)
        expected_sig = auth_mod.sign_url_token(f"unsub:{ids['sub1']}:{ids['camp1']}")

        # Legacy unsigned GET confirmation must NOT embed or leak any HMAC signature
        res_get = client.get(f"/api/embed/unsubscribe/{ids['sub1']}/{ids['camp1']}")
        self.assertEqual(res_get.status_code, 200)
        self.assertNotIn("sig=", res_get.text)
        self.assertNotIn('name="sig"', res_get.text)
        self.assertNotIn(expected_sig, res_get.text)

        # Unsigned POST for save_preferences must still be rejected 403
        res_prefs = client.post(
            f"/api/embed/unsubscribe/{ids['sub1']}/{ids['camp1']}",
            data={"action": "save_preferences"},
        )
        self.assertEqual(res_prefs.status_code, 403)

        # Legacy confirmation POST unsubscribe_all works without oracle token
        res_unsub = client.post(
            f"/api/embed/unsubscribe/{ids['sub1']}/{ids['camp1']}",
            data={"action": "unsubscribe_all"},
        )
        self.assertEqual(res_unsub.status_code, 200)

        # Main SPA HTML serves CSP header with AlpineJS/CDN support
        home = client.get("/")
        self.assertEqual(home.status_code, 200)
        csp = home.headers.get("content-security-policy", "")
        self.assertIn("object-src 'none'", csp)
        self.assertIn("'unsafe-eval'", csp)

    def test_21_oobe_proxy_check_setup_persist_and_admin_probe(self):
        client = TestClient(main_mod.app)
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("POLYPRESS_TRUSTED_PROXIES", None)
            os.environ.pop("FORWARDED_ALLOW_IPS", None)

            bad = client.get("/api/setup/proxy-check?trust=2")
            self.assertEqual(bad.status_code, 200)
            self.assertFalse(bad.json()["candidateValid"])
            self.assertEqual(bad.json()["verdict"], "fail")

            ok = client.get(
                "/api/setup/proxy-check?trust=uniquelocal&spoofProbe=1",
                headers={"X-Forwarded-For": "198.51.100.77"},
            )
            self.assertEqual(ok.status_code, 200)
            self.assertTrue(ok.json()["candidateValid"])
            self.assertTrue(ok.json()["spoofProbePassed"])

            setup_res = client.post(
                "/api/auth/setup",
                json={
                    "app_name": "PolyProxy",
                    "admin_email": "admin@proxy.local",
                    "admin_password": "StrongAdminPassword123!",
                    "public_url": "https://mail.example.org",
                    "trusted_proxy_ips": "uniquelocal",
                },
            )
            self.assertEqual(setup_res.status_code, 200, setup_res.text)
            self.assertEqual(proxy_utils.trusted_proxies_setting(), "uniquelocal")
            self.assertTrue(proxy_utils.is_trusted_proxy_ip("172.18.0.5", proxy_utils.trusted_proxies_setting()))

            # Post-setup lock
            locked = client.get("/api/setup/proxy-check")
            self.assertEqual(locked.status_code, 403)

            # Admin proxy check works with session cookie from setup
            adm = client.get("/api/admin/proxy-check?trust=uniquelocal")
            self.assertEqual(adm.status_code, 200)
            self.assertEqual(adm.json()["evaluatedTrust"], "uniquelocal")

            # HTTPS cookie fallback applies when Host matches public_url
            login_tls = client.post(
                "/api/auth/login",
                json={"email": "admin@proxy.local", "password": "StrongAdminPassword123!"},
                headers={"Host": "mail.example.org"},
            )
            self.assertEqual(login_tls.status_code, 200)
            self.assertIn("secure", login_tls.headers.get("set-cookie", "").lower())

    def test_22_manual_suppression_global_smtp_fallback_single_optin_and_linter_redos(self):
        import deliverability_linter

        ids = self._seed_two_tenants()
        security_utils.embed_rate_limiter._events.clear()
        client = TestClient(main_mod.app)
        hdr1 = self._auth_headers("admin1@alpha.example.org")

        # Create tenant API key for developer v1 endpoints
        key_res = client.post("/api/developer/keys", headers=hdr1, json={"name": "AuditKey"})
        self.assertEqual(key_res.status_code, 200, key_res.text)
        api_key = key_res.json()["key"]
        api_hdr = {"X-PolyPress-Key": api_key}

        # Seed active list-join automation and enable double opt-in on Tenant 1
        db = db_mod.SessionLocal()
        try:
            t1 = db.query(db_mod.Tenant).filter(db_mod.Tenant.id == ids["t1"]).first()
            t1.double_opt_in = True
            flow = db_mod.AutomationFlow(
                tenant_id=ids["t1"],
                name="API Join Welcome",
                is_active=True,
                flow_data={
                    "trigger": {"list_id": ids["list1"]},
                    "nodes": [{"id": "n1", "type": "action_send_email", "config": {"campaign_id": ids["camp1"]}}],
                },
            )
            db.add(flow)
            suppression_service.add_suppression(db, ids["t1"], "manual-api@example.net", reason="manual", sync_subscribers=False)
            suppression_service.add_suppression(db, ids["t1"], "alice@example.net", reason="manual", sync_subscribers=True)
            suppression_service.add_suppression(db, ids["t1"], "unsub-api@example.net", reason="unsubscribe", sync_subscribers=False)
            suppression_service.add_suppression(db, ids["t1"], "hb-api@example.net", reason="hard_bounce", sync_subscribers=False)
            suppression_service.add_suppression(db, ids["t1"], "spam-api@example.net", reason="complaint", sync_subscribers=False)
            suppression_service.add_suppression(db, ids["t1"], "manual-embed@example.net", reason="manual", sync_subscribers=False)
            db.commit()
        finally:
            db.close()

        # 1. Developer v1 subscribers enforces 'manual', 'unsubscribe', 'hard_bounce', 'complaint'
        with patch("sending_worker.send_transactional_email_by_tenant_id") as mock_doi_mail:
            r_man_new = client.post(
                "/api/developer/v1/subscribers",
                headers=api_hdr,
                json={"list_id": ids["list1"], "email": "manual-api@example.net", "name": "Blocked"},
            )
            self.assertEqual(r_man_new.status_code, 200, r_man_new.text)
            self.assertEqual(r_man_new.json()["status"], "unsubscribed")
            self.assertIn("retained suppressed status (manual)", r_man_new.json()["detail"])

            r_man_existing = client.post(
                "/api/developer/v1/subscribers",
                headers=api_hdr,
                json={"list_id": ids["list1"], "email": "  ALICE@example.net  "},
            )
            self.assertEqual(r_man_existing.status_code, 200)
            self.assertEqual(r_man_existing.json()["status"], "unsubscribed")
            self.assertIn("retained suppressed status (manual)", r_man_existing.json()["detail"])

            r_unsub = client.post(
                "/api/developer/v1/subscribers",
                headers=api_hdr,
                json={"list_id": ids["list1"], "email": "unsub-api@example.net"},
            )
            self.assertEqual(r_unsub.status_code, 200)
            self.assertEqual(r_unsub.json()["status"], "unsubscribed")
            self.assertIn("retained suppressed status (unsubscribe)", r_unsub.json()["detail"])

            r_hb = client.post(
                "/api/developer/v1/subscribers",
                headers=api_hdr,
                json={"list_id": ids["list1"], "email": "hb-api@example.net"},
            )
            self.assertEqual(r_hb.status_code, 200)
            self.assertEqual(r_hb.json()["status"], "bounced")

            r_spam = client.post(
                "/api/developer/v1/subscribers",
                headers=api_hdr,
                json={"list_id": ids["list1"], "email": "spam-api@example.net"},
            )
            self.assertEqual(r_spam.status_code, 200)
            self.assertEqual(r_spam.json()["status"], "spam")

            mock_doi_mail.assert_not_called()

        db = db_mod.SessionLocal()
        try:
            self.assertEqual(db.query(db_mod.AutomationState).count(), 0)
            man_sub = db.query(db_mod.Subscriber).filter(
                db_mod.Subscriber.list_id == ids["list1"],
                db_mod.Subscriber.email == "manual-api@example.net",
            ).first()
            self.assertIsNotNone(man_sub)
            self.assertEqual(man_sub.status, "unsubscribed")
            self.assertIsNone(man_sub.double_opt_in_token)
        finally:
            db.close()

        # 2. Public embed signup enforces 'manual' suppression (submit + stale DOI confirm)
        with patch("sending_worker.send_transactional_email_by_tenant_id") as mock_embed_doi:
            r_emb_man = client.post(
                f"/api/embed/subscribe/{ids['list1']}/submit",
                data={"email": "Manual-Embed@example.net", "name": "Blocked Embed"},
            )
            self.assertEqual(r_emb_man.status_code, 200)
            self.assertIn("Unable to Subscribe", r_emb_man.text)
            mock_embed_doi.assert_not_called()

            # Pending DOI user later manually suppressed cannot confirm via stale token
            r_emb_late = client.post(
                f"/api/embed/subscribe/{ids['list1']}/submit",
                data={"email": "late-manual@example.net", "name": "Late"},
            )
            self.assertEqual(r_emb_late.status_code, 200)
            self.assertIn("Check Your Inbox", r_emb_late.text)

        db = db_mod.SessionLocal()
        try:
            emb_man_sub = db.query(db_mod.Subscriber).filter(
                db_mod.Subscriber.tenant_id == ids["t1"],
                db_mod.Subscriber.email == "Manual-Embed@example.net",
            ).first()
            self.assertIsNone(emb_man_sub)

            late_sub = db.query(db_mod.Subscriber).filter(
                db_mod.Subscriber.list_id == ids["list1"],
                db_mod.Subscriber.email == "late-manual@example.net",
            ).first()
            self.assertIsNotNone(late_sub)
            late_token = late_sub.double_opt_in_token
            self.assertTrue(late_token)
            suppression_service.add_suppression(db, ids["t1"], "late-manual@example.net", reason="manual", sync_subscribers=True)
            db.commit()
        finally:
            db.close()

        r_confirm_blocked = client.get(f"/api/embed/confirm-optin/{late_token}")
        self.assertEqual(r_confirm_blocked.status_code, 400)
        self.assertIn("Unable to Subscribe", r_confirm_blocked.text)
        db = db_mod.SessionLocal()
        try:
            late_after = db.query(db_mod.Subscriber).filter(db_mod.Subscriber.email == "late-manual@example.net").first()
            self.assertNotEqual(late_after.status, "active")
            self.assertIsNone(late_after.double_opt_in_token)
            self.assertTrue(suppression_service.is_suppressed(db, ids["t1"], "late-manual@example.net"))
            late_after_id = late_after.id
        finally:
            db.close()

        # Preference center update cannot re-activate a 'manual' suppressed address
        pref_sig = auth.sign_url_token(f"unsub:{late_after_id}:{ids['camp1']}")
        r_pref_blocked = client.post(
            f"/api/embed/unsubscribe/{late_after_id}/{ids['camp1']}?sig={pref_sig}",
            data={"action": "update_preferences", "lists": [str(ids["list1"])]},
        )
        self.assertEqual(r_pref_blocked.status_code, 200)
        db = db_mod.SessionLocal()
        try:
            late_pref_after = db.query(db_mod.Subscriber).filter(db_mod.Subscriber.id == late_after_id).first()
            self.assertNotEqual(late_pref_after.status, "active")
        finally:
            db.close()

        # 3. Double opt-in keeps 'unsubscribe' until confirmed; single opt-in clears 'unsubscribe' cleanly
        db = db_mod.SessionLocal()
        try:
            suppression_service.add_suppression(db, ids["t1"], "rejoin-doi@example.net", reason="unsubscribe", sync_subscribers=False)
            db.add(db_mod.Subscriber(
                tenant_id=ids["t1"], list_id=ids["list1"], email="rejoin-doi@example.net", name="DOI Rejoin", status="unsubscribed"
            ))
            db.commit()
        finally:
            db.close()

        with patch("sending_worker.send_transactional_email_by_tenant_id"):
            r_doi_sub = client.post(
                f"/api/embed/subscribe/{ids['list1']}/submit",
                data={"email": "rejoin-doi@example.net"},
            )
            self.assertEqual(r_doi_sub.status_code, 200)
            self.assertIn("Check Your Inbox", r_doi_sub.text)

        db = db_mod.SessionLocal()
        try:
            # Must remain suppressed until double opt-in confirmation link is visited
            self.assertTrue(suppression_service.is_suppressed(db, ids["t1"], "rejoin-doi@example.net"))
            doi_sub = db.query(db_mod.Subscriber).filter(
                db_mod.Subscriber.list_id == ids["list1"],
                db_mod.Subscriber.email == "rejoin-doi@example.net",
            ).first()
            doi_token = doi_sub.double_opt_in_token
        finally:
            db.close()

        r_doi_ok = client.get(f"/api/embed/confirm-optin/{doi_token}")
        self.assertEqual(r_doi_ok.status_code, 200)
        db = db_mod.SessionLocal()
        try:
            self.assertFalse(suppression_service.is_suppressed(db, ids["t1"], "rejoin-doi@example.net"))
            # Switch Tenant 1 to single opt-in and seed case-variant unsubscribed contact + cross-list unsubscribed contact
            t1 = db.query(db_mod.Tenant).filter(db_mod.Tenant.id == ids["t1"]).first()
            t1.double_opt_in = False
            suppression_service.add_suppression(db, ids["t1"], "rejoin-single@example.net", reason="unsubscribe", sync_subscribers=False)
            db.add(db_mod.Subscriber(
                tenant_id=ids["t1"], list_id=ids["list1"], email="Rejoin-Single@example.net", name="Single", status="unsubscribed"
            ))
            suppression_service.add_suppression(db, ids["t1"], "rejoin-otherlist@example.net", reason="unsubscribe", sync_subscribers=False)
            db.add(db_mod.Subscriber(
                tenant_id=ids["t1"], list_id=ids["list1"], email="rejoin-otherlist@example.net", name="Other", status="unsubscribed"
            ))
            db.commit()
        finally:
            db.close()

        r_single_existing = client.post(
            f"/api/embed/subscribe/{ids['list1']}/submit",
            data={"email": "rejoin-single@example.net"},
        )
        self.assertEqual(r_single_existing.status_code, 200)
        self.assertIn("successfully subscribed", r_single_existing.text)

        r_single_new_list = client.post(
            f"/api/embed/subscribe/{ids['list1b']}/submit",
            data={"email": "rejoin-otherlist@example.net"},
        )
        self.assertEqual(r_single_new_list.status_code, 200)
        self.assertIn("successfully subscribed", r_single_new_list.text)

        db = db_mod.SessionLocal()
        try:
            matches = db.query(db_mod.Subscriber).filter(
                db_mod.Subscriber.list_id == ids["list1"],
                db_mod.func.lower(db_mod.Subscriber.email) == "rejoin-single@example.net",
            ).all()
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0].status, "active")
            self.assertFalse(suppression_service.is_suppressed(db, ids["t1"], "rejoin-single@example.net"))

            other_b = db.query(db_mod.Subscriber).filter(
                db_mod.Subscriber.list_id == ids["list1b"],
                db_mod.Subscriber.email == "rejoin-otherlist@example.net",
            ).first()
            self.assertIsNotNone(other_b)
            self.assertEqual(other_b.status, "active")
            self.assertFalse(suppression_service.is_suppressed(db, ids["t1"], "rejoin-otherlist@example.net"))
        finally:
            db.close()

        # 4. POST /api/developer/v1/send supports Global SMTP Relay Fallback when tenant.smtp_host is unset
        db = db_mod.SessionLocal()
        try:
            t1 = db.query(db_mod.Tenant).filter(db_mod.Tenant.id == ids["t1"]).first()
            t1.smtp_host = None
            t1.direct_send = False
            gs = db.query(db_mod.GlobalSettings).first()
            gs.smtp_host = None
            db.commit()
            sending_worker.invalidate_global_settings_cache()
        finally:
            db.close()

        r_send_no_smtp = client.post(
            "/api/developer/v1/send",
            headers=api_hdr,
            json={"to_email": "direct-rec@example.net", "subject": "Hi", "body_html": "<p>Hello</p>"},
        )
        self.assertEqual(r_send_no_smtp.status_code, 502)

        db = db_mod.SessionLocal()
        try:
            gs = db.query(db_mod.GlobalSettings).first()
            gs.smtp_host = "93.184.216.34"
            gs.smtp_port = 587
            gs.smtp_username = "global-relay-user"
            gs.smtp_password = "global-relay-pass"
            gs.smtp_use_tls = True
            gs.smtp_use_ssl = False
            db.commit()
        finally:
            db.close()

        sending_worker.thread_local.smtp_conns = {}
        mock_global_smtp = MagicMock()
        with patch("sending_worker.is_safe_mail_host", return_value=(True, "ok")), \
             patch("sending_worker.smtplib.SMTP", return_value=mock_global_smtp) as m_smtp_cls:
            r_send_global = client.post(
                "/api/developer/v1/send",
                headers=api_hdr,
                json={"to_email": "direct-rec@example.net", "subject": "Global Fallback", "body_html": "<p>Hi</p>"},
            )
            self.assertEqual(r_send_global.status_code, 200, r_send_global.text)
            self.assertEqual(r_send_global.json()["status"], "success")
            m_smtp_cls.assert_called_once_with("93.184.216.34", 587, timeout=15.0)
            mock_global_smtp.login.assert_called_once_with("global-relay-user", "global-relay-pass")
            mock_global_smtp.sendmail.assert_called_once()
        sending_worker.thread_local.smtp_conns = {}

        # Direct Send + smtp_fallback=True also routes through Global SMTP Relay when direct MTA fails
        db = db_mod.SessionLocal()
        try:
            t1 = db.query(db_mod.Tenant).filter(db_mod.Tenant.id == ids["t1"]).first()
            t1.direct_send = True
            db.commit()
        finally:
            db.close()

        with patch("sending_worker.send_direct_mta", return_value=(False, False, 550, "Port 25 blocked", False)):
            r_direct_no_fb = client.post(
                "/api/developer/v1/send",
                headers=api_hdr,
                json={"to_email": "direct-rec@example.net", "subject": "No FB", "body_html": "<p>Hi</p>", "smtp_fallback": False},
            )
            self.assertEqual(r_direct_no_fb.status_code, 502)

            sending_worker.thread_local.smtp_conns = {}
            mock_fb_smtp = MagicMock()
            with patch("sending_worker.is_safe_mail_host", return_value=(True, "ok")), \
                 patch("sending_worker.smtplib.SMTP", return_value=mock_fb_smtp) as m_fb_cls:
                r_direct_with_fb = client.post(
                    "/api/developer/v1/send",
                    headers=api_hdr,
                    json={"to_email": "direct-rec@example.net", "subject": "With FB", "body_html": "<p>Hi</p>", "smtp_fallback": True},
                )
                self.assertEqual(r_direct_with_fb.status_code, 200, r_direct_with_fb.text)
                m_fb_cls.assert_called_once_with("93.184.216.34", 587, timeout=15.0)
                mock_fb_smtp.sendmail.assert_called_once()
            sending_worker.thread_local.smtp_conns = {}

        # 5. deliverability_linter handles unclosed <style>/<script> openers in linear time (no ReDoS)
        db = db_mod.SessionLocal()
        try:
            c1 = db.query(db_mod.Campaign).filter(db_mod.Campaign.id == ids["camp1"]).first()
            t1 = db.query(db_mod.Tenant).filter(db_mod.Tenant.id == ids["t1"]).first()
            gs = db.query(db_mod.GlobalSettings).first()
            for opener in ("<style>", "<script>"):
                payload_html = (opener * 40000) + '<p>Hello {{name}}</p><a href="{{unsubscribe_url}}">Unsub</a>'
                t0 = time.monotonic()
                res_lint = deliverability_linter.lint_campaign_content(
                    c1, t1, gs, db,
                    override_payload={"subject": "Perf Test", "body_html": payload_html},
                    check_links=False,
                )
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 1.5, f"Linter took {elapsed:.2f}s on unclosed {opener} payload")
                by_id = {c["id"]: c for c in res_lint["checks"]}
                self.assertEqual(by_id["template_syntax"]["severity"], "pass")

            res_bad_delim = deliverability_linter.lint_campaign_content(
                c1, t1, gs, db,
                override_payload={
                    "subject": "Syntax Test",
                    "body_html": '<style>.x{{color:#000;}}</style><p>Bad {{unclosed</p><a href="{{unsubscribe_url}}">Unsub</a>',
                },
                check_links=False,
            )
            by_id_bad = {c["id"]: c for c in res_bad_delim["checks"]}
            self.assertEqual(by_id_bad["template_syntax"]["severity"], "error")
        finally:
            db.close()

        # 6. DOCKER_README.md OIDC email_verified recommendation is not inverted
        with open(os.path.join(ROOT_DIR, "DOCKER_README.md"), "r", encoding="utf-8") as f:
            docker_readme = f.read()
        self.assertNotIn("that always sets `email_verified`", docker_readme)
        self.assertIn("omits the `email_verified` claim", docker_readme)

    def test_23_embed_csp_frame_ancestors_proxy_ip_and_mass_retry_failed_logs(self):
        ids = self._seed_two_tenants()
        client = TestClient(main_mod.app)
        hdr1 = self._auth_headers("admin1@alpha.example.org")

        # 1. Embed subscribe iframe allows cross-origin framing via CSP frame-ancestors *; SPA restricts to 'self'
        r_home = client.get("/")
        self.assertEqual(r_home.status_code, 200)
        self.assertIn("frame-ancestors 'self'", r_home.headers.get("content-security-policy", ""))
        self.assertEqual(r_home.headers.get("x-frame-options"), "DENY")

        r_embed = client.get(f"/api/embed/subscribe/{ids['list1']}")
        self.assertEqual(r_embed.status_code, 200)
        self.assertIn("frame-ancestors *", r_embed.headers.get("content-security-policy", ""))
        self.assertIsNone(r_embed.headers.get("x-frame-options"))

        # 2. proxy_utils.client_ip used consistently on tracking endpoint (trusted vs untrusted peer)
        proxy_utils.set_runtime_trusted_proxies("127.0.0.1,::1")
        r_trk_trusted = client.get(
            f"/api/track/open/{ids['camp1']}/{ids['sub1']}.gif",
            headers={"X-Forwarded-For": "203.0.113.55", "User-Agent": "Mozilla/5.0 Chrome/120.0"},
        )
        self.assertEqual(r_trk_trusted.status_code, 200)

        proxy_utils.set_runtime_trusted_proxies("10.0.0.1")
        r_trk_untrusted = client.get(
            f"/api/track/open/{ids['camp1']}/{ids['sub1']}.gif",
            headers={"X-Forwarded-For": "203.0.113.99", "User-Agent": "Mozilla/5.0 Chrome/120.0"},
        )
        self.assertEqual(r_trk_untrusted.status_code, 200)
        proxy_utils.set_runtime_trusted_proxies("127.0.0.1,::1")

        db = db_mod.SessionLocal()
        try:
            logs = db.query(db_mod.TrackingLog).order_by(db_mod.TrackingLog.id.asc()).all()
            self.assertEqual(len(logs), 2)
            self.assertEqual(logs[0].ip_address, "203.0.113.55")
            self.assertEqual(logs[1].ip_address, "testclient")
        finally:
            db.close()

        # 3. Mass retry of failed SMTP/MTA queue items in Sending Settings
        db = db_mod.SessionLocal()
        try:
            t1_user = db_mod.User(
                email="user1@alpha.example.org",
                name="Tenant User",
                role="tenant_user",
                tenant_id=ids["t1"],
                allowed_tenants=[ids["t1"]],
                password_hash=auth.hash_password("UserPass123!"),
                is_active=True,
                auth_type="local",
            )
            sub_sup = db_mod.Subscriber(
                tenant_id=ids["t1"], list_id=ids["list1"], email="bounced@example.net", name="Bounced", status="bounced"
            )
            sub_cancel = db_mod.Subscriber(
                tenant_id=ids["t1"], list_id=ids["list1"], email="canc@example.net", name="Canc", status="active"
            )
            db.add_all([t1_user, sub_sup, sub_cancel])
            suppression_service.add_suppression(db, ids["t1"], "bounced@example.net", reason="hard_bounce", sync_subscribers=False)

            orig_sent_at = datetime.utcnow() - timedelta(days=5)
            camp1 = db.query(db_mod.Campaign).filter(db_mod.Campaign.id == ids["camp1"]).first()
            camp1.status = "completed"
            camp1.failed_count = 2
            camp1.sent_count = 0
            camp1.sent_at = orig_sent_at

            camp_cancelled = db_mod.Campaign(
                tenant_id=ids["t1"],
                list_id=ids["list1"],
                list_ids=[ids["list1"]],
                name="Cancelled Camp",
                subject="Cancelled",
                body_html="<p>Cancelled</p>",
                status="cancelled",
            )
            db.add(camp_cancelled)
            db.commit()
            db.refresh(sub_sup)
            db.refresh(sub_cancel)
            db.refresh(camp_cancelled)

            old_dt = datetime.utcnow() - timedelta(days=5)
            q_retryable = db_mod.QueueItem(
                tenant_id=ids["t1"],
                campaign_id=ids["camp1"],
                subscriber_id=ids["sub1"],
                email="alice@example.net",
                subject="Alpha Subject",
                status="failed",
                retries=3,
                error_code=554,
                error_message="Temporary relay error",
                last_mx_response="554 Try later",
                created_at=old_dt,
                updated_at=old_dt,
            )
            q_suppressed = db_mod.QueueItem(
                tenant_id=ids["t1"],
                campaign_id=ids["camp1"],
                subscriber_id=sub_sup.id,
                email="bounced@example.net",
                subject="Alpha Subject",
                status="failed",
                retries=1,
                error_code=550,
                error_message="550 User unknown",
                last_mx_response="550 User unknown",
            )
            q_cancelled = db_mod.QueueItem(
                tenant_id=ids["t1"],
                campaign_id=camp_cancelled.id,
                subscriber_id=sub_cancel.id,
                email="canc@example.net",
                subject="Cancelled",
                status="failed",
                retries=1,
                error_code=421,
                error_message="Service unavailable",
            )
            q_other_tenant = db_mod.QueueItem(
                tenant_id=ids["t2"],
                campaign_id=ids["camp2"],
                subscriber_id=ids["sub2"],
                email="victim@secret-corp.test",
                subject="Beta Subject",
                status="failed",
                retries=1,
                error_code=554,
                error_message="Beta failure",
            )
            db.add_all([q_retryable, q_suppressed, q_cancelled, q_other_tenant])
            db.commit()
            q_retryable_id = q_retryable.id
            q_suppressed_id = q_suppressed.id
            q_cancelled_id = q_cancelled.id
            q_other_id = q_other_tenant.id
        finally:
            db.close()

        # tenant_user role cannot mass-retry failed logs
        hdr_user = self._auth_headers("user1@alpha.example.org")
        r_forbidden = client.post("/api/tenants/my/retry-failed-logs", headers=hdr_user)
        self.assertEqual(r_forbidden.status_code, 403)

        # tenant_admin mass-retries eligible failed items
        r_retry = client.post("/api/tenants/my/retry-failed-logs", headers=hdr1)
        self.assertEqual(r_retry.status_code, 200, r_retry.text)
        body = r_retry.json()
        self.assertEqual(body["retried"], 1)
        self.assertEqual(body["skipped"], 2)

        db = db_mod.SessionLocal()
        try:
            q_ret = db.query(db_mod.QueueItem).filter(db_mod.QueueItem.id == q_retryable_id).first()
            q_sup = db.query(db_mod.QueueItem).filter(db_mod.QueueItem.id == q_suppressed_id).first()
            q_can = db.query(db_mod.QueueItem).filter(db_mod.QueueItem.id == q_cancelled_id).first()
            q_oth = db.query(db_mod.QueueItem).filter(db_mod.QueueItem.id == q_other_id).first()
            camp1 = db.query(db_mod.Campaign).filter(db_mod.Campaign.id == ids["camp1"]).first()

            self.assertEqual(q_ret.status, "pending")
            self.assertEqual(q_ret.retries, 0)
            self.assertIsNone(q_ret.error_code)
            self.assertIsNone(q_ret.error_message)
            self.assertIsNone(q_ret.last_mx_response)
            self.assertGreater(q_ret.created_at, datetime.utcnow() - timedelta(minutes=1))

            self.assertEqual(q_sup.status, "failed")
            self.assertEqual(q_can.status, "failed")
            self.assertEqual(q_oth.status, "failed")

            self.assertEqual(camp1.status, "sending")
            self.assertEqual(camp1.failed_count, 1)
            self.assertEqual(camp1.sent_at, orig_sent_at)
        finally:
            db.close()

        # Worker immediately delivers the retried item and reconciles campaign back to 'completed'
        with patch("sending_worker.send_external_smtp", return_value=(True, True, 250, "Sent successfully", False)):
            sending_worker.deliver_item_task(q_retryable_id)

        db = db_mod.SessionLocal()
        try:
            q_ret = db.query(db_mod.QueueItem).filter(db_mod.QueueItem.id == q_retryable_id).first()
            camp1 = db.query(db_mod.Campaign).filter(db_mod.Campaign.id == ids["camp1"]).first()
            self.assertEqual(q_ret.status, "sent")
            self.assertEqual(camp1.status, "completed")
            self.assertEqual(camp1.sent_count, 1)
            self.assertEqual(camp1.failed_count, 1)
        finally:
            db.close()

        # Calling retry again when only suppressed/cancelled failures remain returns retried=0
        r_retry_none = client.post("/api/tenants/my/retry-failed-logs", headers=hdr1)
        self.assertEqual(r_retry_none.status_code, 200)
        self.assertEqual(r_retry_none.json()["retried"], 0)
        self.assertEqual(r_retry_none.json()["skipped"], 2)

        # Verify Sending Settings UI & JS wire retryFailedLogs()
        with open(os.path.join(BACKEND_DIR, "static", "templates", "settings.html"), "r", encoding="utf-8") as f:
            settings_html = f.read()
        self.assertIn("retryFailedLogs()", settings_html)
        self.assertIn("clearFailedLogs()", settings_html)
        with open(os.path.join(BACKEND_DIR, "static", "app.js"), "r", encoding="utf-8") as f:
            app_js = f.read()
        self.assertIn("/api/tenants/my/retry-failed-logs", app_js)

    def test_24_direct_send_opportunistic_tls_setting_and_ssl_error_classification(self):
        import ssl

        ids = self._seed_two_tenants()
        client = TestClient(main_mod.app)
        hdr1 = self._auth_headers("admin1@alpha.example.org")
        hdr_sa = self._auth_headers("super@example.org")

        # 1. Defaults to True and persists via /api/tenants/my and /api/tenants/{id}
        r_get = client.get("/api/tenants/my", headers=hdr1)
        self.assertEqual(r_get.status_code, 200)
        self.assertIs(r_get.json()["direct_send_opportunistic_tls"], True)

        r_put_false = client.put("/api/tenants/my", headers=hdr1, json={"direct_send_opportunistic_tls": False})
        self.assertEqual(r_put_false.status_code, 200)
        self.assertIs(client.get("/api/tenants/my", headers=hdr1).json()["direct_send_opportunistic_tls"], False)

        r_sa_true = client.put(f"/api/tenants/{ids['t1']}", headers=hdr_sa, json={"direct_send_opportunistic_tls": True})
        self.assertEqual(r_sa_true.status_code, 200)
        self.assertIs(r_sa_true.json()["direct_send_opportunistic_tls"], True)

        # 2. send_direct_mta uses unverified opportunistic SSLContext when enabled, strict SSLContext when disabled
        db = db_mod.SessionLocal()
        try:
            t1 = db.query(db_mod.Tenant).filter(db_mod.Tenant.id == ids["t1"]).first()
            t1.direct_send = True
            t1.direct_send_opportunistic_tls = True
            db.commit()
            item = db_mod.QueueItem(
                id=0, tenant_id=t1.id, campaign_id=ids["camp1"], subscriber_id=ids["sub1"],
                email="user@zoominternet.net", subject="Hello", body_html="<p>Hi</p>",
            )

            mock_srv_opp = MagicMock()
            mock_srv_opp.has_extn.return_value = True
            with patch("sending_worker.get_mx_records", return_value=["mx.armstrong.syn-alias.com"]), \
                 patch("sending_worker.resolve_safe_mx_ips", return_value=(True, "ok", ["93.184.216.34"])), \
                 patch("sending_worker.smtplib.SMTP", return_value=mock_srv_opp):
                ok_opp, _tr, code_opp, _msg_opp, _b = sending_worker.send_direct_mta(item, t1)
                self.assertTrue(ok_opp)
                self.assertEqual(code_opp, 250)
                opp_ctx = mock_srv_opp.starttls.call_args.kwargs["context"]
                self.assertFalse(opp_ctx.check_hostname)
                self.assertEqual(opp_ctx.verify_mode, ssl.CERT_NONE)

            t1.direct_send_opportunistic_tls = False
            db.commit()
            mock_srv_strict = MagicMock()
            mock_srv_strict.has_extn.return_value = True
            with patch("sending_worker.get_mx_records", return_value=["mx.armstrong.syn-alias.com"]), \
                 patch("sending_worker.resolve_safe_mx_ips", return_value=(True, "ok", ["93.184.216.34"])), \
                 patch("sending_worker.smtplib.SMTP", return_value=mock_srv_strict):
                ok_strict, _tr, code_strict, _msg_strict, _b = sending_worker.send_direct_mta(item, t1)
                self.assertTrue(ok_strict)
                self.assertEqual(code_strict, 250)
                strict_ctx = mock_srv_strict.starttls.call_args.kwargs["context"]
                self.assertTrue(strict_ctx.check_hostname)
                self.assertEqual(strict_ctx.verify_mode, ssl.CERT_REQUIRED)

            # 3. send_external_smtp always enforces strict verification even when direct_send_opportunistic_tls=True
            t1.direct_send_opportunistic_tls = True
            t1.smtp_host = "93.184.216.34"
            t1.smtp_port = 587
            t1.smtp_use_ssl = False
            t1.smtp_use_tls = True
            db.commit()

            sending_worker.thread_local.smtp_conns = {}
            mock_srv_relay = MagicMock()
            with patch("sending_worker.is_safe_mail_host", return_value=(True, "ok")), \
                 patch("sending_worker.smtplib.SMTP", return_value=mock_srv_relay):
                ok_relay, _tr, _code, _msg, _b = sending_worker.send_external_smtp(item, t1)
                self.assertTrue(ok_relay)
                relay_ctx = mock_srv_relay.starttls.call_args.kwargs["context"]
                self.assertTrue(relay_ctx.check_hostname)
                self.assertEqual(relay_ctx.verify_mode, ssl.CERT_REQUIRED)
            sending_worker.thread_local.smtp_conns = {}
        finally:
            db.close()

        # 4. parse_smtp_exception classifies ssl.SSLError cleanly as transient TLS error (454)
        is_trans, code, msg, is_bounce = sending_worker.parse_smtp_exception(
            ssl.SSLCertVerificationError("Hostname mismatch, certificate is not valid for 'mx.armstrong.syn-alias.com'")
        )
        self.assertTrue(is_trans)
        self.assertEqual(code, 454)
        self.assertIn("TLS / SSL Handshake Error", msg)
        self.assertFalse(is_bounce)

        # 5. POST /api/tenants/test-smtp forwards direct_send_opportunistic_tls from payload
        captured_tenants = []
        def _fake_test_direct(item_arg, tenant_arg):
            captured_tenants.append(tenant_arg.direct_send_opportunistic_tls)
            return True, True, 250, "Sent successfully", False

        with patch("sending_worker.send_direct_mta", side_effect=_fake_test_direct):
            r_test = client.post(
                "/api/tenants/test-smtp",
                headers=hdr1,
                json={"test_email": "probe@example.net", "direct_send": True, "direct_send_opportunistic_tls": False},
            )
            self.assertEqual(r_test.status_code, 200, r_test.text)
        self.assertEqual(captured_tenants, [False])

        # 6. Sending Settings UI & JS wire direct_send_opportunistic_tls
        with open(os.path.join(BACKEND_DIR, "static", "templates", "settings.html"), "r", encoding="utf-8") as f:
            settings_html = f.read()
        self.assertIn("direct_send_opportunistic_tls", settings_html)
        with open(os.path.join(BACKEND_DIR, "static", "app.js"), "r", encoding="utf-8") as f:
            app_js = f.read()
        self.assertIn("direct_send_opportunistic_tls", app_js)

    def test_25_oidc_flow_csp_and_sandbox_iframes(self):
        import urllib.parse

        # 1. HTML CSP allows CDN source maps in connect-src
        client = TestClient(main_mod.app)
        home_res = client.get("/")
        self.assertEqual(home_res.status_code, 200)
        csp = home_res.headers.get("content-security-policy", "")
        self.assertIn("connect-src 'self' https://unpkg.com https://cdn.jsdelivr.net", csp)

        # 2. index.html conditionally mounts sandboxed iframes inside <template x-if=...>
        with open(os.path.join(BACKEND_DIR, "static", "index.html"), "r", encoding="utf-8") as f:
            index_html = f.read()
        self.assertIn('<template x-if="modals.campaignPreview">', index_html)
        self.assertIn('<iframe id="previewIframe" sandbox=""', index_html)
        self.assertIn('<template x-if="modals.stats && showClickMapVisualizer">', index_html)
        self.assertIn('<iframe id="clickMapIframe" sandbox="allow-same-origin"', index_html)

        # 3. End-to-end mocked OIDC flow + error redirect mapping
        db = db_mod.SessionLocal()
        saved_settings = {}
        created_emails = ["oidc_test_25@alpha.example.org", "local_test_25@alpha.example.org", "blocked_25@denied.example.net"]
        try:
            gs = db.query(db_mod.GlobalSettings).first()
            if not gs:
                gs = db_mod.GlobalSettings()
                db.add(gs)
                db.commit()
                db.refresh(gs)
            for field in (
                "oidc_enabled",
                "oidc_issuer",
                "oidc_client_id",
                "oidc_client_secret",
                "oidc_require_email_verified",
                "allowed_domains",
                "public_url",
            ):
                saved_settings[field] = getattr(gs, field, None)

            gs.oidc_enabled = True
            gs.oidc_issuer = "https://idp.example.com"
            gs.oidc_client_id = "polypress-test"
            gs.oidc_client_secret = "polypress-secret"
            gs.oidc_require_email_verified = False
            gs.allowed_domains = None
            gs.public_url = "https://polypress.example.com"

            oidc_u = db_mod.User(
                email="oidc_test_25@alpha.example.org",
                name="OIDC Test User",
                role="super_admin",
                auth_type="oidc",
                is_active=True,
            )
            local_u = db_mod.User(
                email="local_test_25@alpha.example.org",
                name="Local Test User",
                role="tenant_user",
                auth_type="local",
                password_hash=auth_mod.hash_password("Pass1234!"),
                is_active=True,
            )
            db.add_all([oidc_u, local_u])
            db.commit()

            def _make_fake_http(userinfo_payload):
                def _fake_http(req, url, **kwargs):
                    m = MagicMock()
                    m.raise_for_status = lambda: None
                    if url.endswith(".well-known/openid-configuration"):
                        m.json.return_value = {
                            "authorization_endpoint": "https://idp.example.com/auth",
                            "token_endpoint": "https://idp.example.com/token",
                            "userinfo_endpoint": "https://idp.example.com/userinfo",
                        }
                    elif "token" in url:
                        m.json.return_value = {"access_token": "tok-test-25"}
                    elif "userinfo" in url:
                        m.json.return_value = userinfo_payload
                    return m
                return _fake_http

            https_client = TestClient(main_mod.app, base_url="https://polypress.example.com")
            with patch("routes.auth_routes.is_safe_outbound_url", return_value=(True, "")):
                # 3a. Success path
                with patch(
                    "routes.auth_routes.safe_http_request",
                    side_effect=_make_fake_http({"email": "oidc_test_25@alpha.example.org", "name": "OIDC Test User", "email_verified": True}),
                ):
                    r_url = https_client.get("/api/auth/oidc/url")
                    self.assertEqual(r_url.status_code, 200, r_url.text)
                    state_val = urllib.parse.parse_qs(urllib.parse.urlparse(r_url.json()["url"]).query)["state"][0]
                    r_cb = https_client.get(
                        f"/api/auth/oidc/callback?code=abc&state={urllib.parse.quote(state_val)}",
                        follow_redirects=False,
                    )
                    self.assertIn(r_cb.status_code, (302, 307))
                    self.assertEqual(r_cb.headers.get("location"), "/#/")
                    set_cookies = r_cb.headers.get_list("set-cookie")
                    session_cookies = [c for c in set_cookies if c.startswith("polypress_session=")]
                    self.assertTrue(session_cookies, set_cookies)
                    self.assertIn("Secure", session_cookies[0])
                    cleared_state = [c for c in set_cookies if c.startswith("polypress_oidc_state=")]
                    self.assertTrue(cleared_state, set_cookies)
                    self.assertIn("Max-Age=0", cleared_state[0])
                    r_me = https_client.get("/api/auth/me")
                    self.assertEqual(r_me.status_code, 200, r_me.text)
                    self.assertEqual(r_me.json()["email"], "oidc_test_25@alpha.example.org")

                # 3b. Local-account-only collision redirects to local_account_only
                with patch(
                    "routes.auth_routes.safe_http_request",
                    side_effect=_make_fake_http({"email": "local_test_25@alpha.example.org", "name": "Local Test User", "email_verified": True}),
                ):
                    r_url2 = https_client.get("/api/auth/oidc/url")
                    self.assertEqual(r_url2.status_code, 200)
                    state_val2 = urllib.parse.parse_qs(urllib.parse.urlparse(r_url2.json()["url"]).query)["state"][0]
                    r_cb2 = https_client.get(
                        f"/api/auth/oidc/callback?code=abc&state={urllib.parse.quote(state_val2)}",
                        follow_redirects=False,
                    )
                    self.assertEqual(r_cb2.headers.get("location"), "/#/login?error=local_account_only")

                # 3c. Disallowed email domain redirects to domain_not_allowed
                gs.allowed_domains = "alpha.example.org"
                db.commit()
                with patch(
                    "routes.auth_routes.safe_http_request",
                    side_effect=_make_fake_http({"email": "blocked_25@denied.example.net", "name": "Blocked User", "email_verified": True}),
                ):
                    r_url3 = https_client.get("/api/auth/oidc/url")
                    self.assertEqual(r_url3.status_code, 200)
                    state_val3 = urllib.parse.parse_qs(urllib.parse.urlparse(r_url3.json()["url"]).query)["state"][0]
                    r_cb3 = https_client.get(
                        f"/api/auth/oidc/callback?code=abc&state={urllib.parse.quote(state_val3)}",
                        follow_redirects=False,
                    )
                    self.assertEqual(r_cb3.headers.get("location"), "/#/login?error=domain_not_allowed")
        finally:
            if saved_settings:
                gs = db.query(db_mod.GlobalSettings).first()
                if gs:
                    for field, val in saved_settings.items():
                        setattr(gs, field, val)
            db.query(db_mod.User).filter(db_mod.User.email.in_(created_emails)).delete(synchronize_session=False)
            db.commit()
            db.close()

    def test_26_global_disable_ipv6_setting_and_network_enforcement(self):
        import errno
        import ipaddress
        import socket
        import security_utils
        import sending_worker
        from types import SimpleNamespace

        self._seed_two_tenants()
        client = TestClient(main_mod.app)
        hdr_sa = self._auth_headers("super@example.org")
        saved_env = os.environ.get("POLYPRESS_DISABLE_IPV6")
        db = db_mod.SessionLocal()
        saved_db_val = False
        try:
            os.environ.pop("POLYPRESS_DISABLE_IPV6", None)
            gs = db.query(db_mod.GlobalSettings).first()
            saved_db_val = bool(getattr(gs, "disable_ipv6", False)) if gs else False
            if gs:
                gs.disable_ipv6 = False
                db.commit()
            security_utils.set_runtime_disable_ipv6(False)

            # 1. Defaults to False and persists via /api/tenants/global-settings
            r_get = client.get("/api/tenants/global-settings", headers=hdr_sa)
            self.assertEqual(r_get.status_code, 200, r_get.text)
            self.assertIs(r_get.json().get("disable_ipv6"), False)
            self.assertIs(r_get.json().get("disable_ipv6_env_locked"), False)
            self.assertFalse(security_utils.is_ipv6_disabled())

            r_put = client.put("/api/tenants/global-settings", headers=hdr_sa, json={"disable_ipv6": True})
            self.assertEqual(r_put.status_code, 200, r_put.text)
            self.assertIs(r_put.json().get("disable_ipv6"), True)
            self.assertTrue(security_utils.is_ipv6_disabled())

            # 2. POLYPRESS_DISABLE_IPV6 overrides DB setting and sets disable_ipv6_env_locked
            os.environ["POLYPRESS_DISABLE_IPV6"] = "false"
            self.assertFalse(security_utils.is_ipv6_disabled())
            r_env_false = client.get("/api/tenants/global-settings", headers=hdr_sa)
            self.assertIs(r_env_false.json().get("disable_ipv6_env_locked"), True)

            os.environ["POLYPRESS_DISABLE_IPV6"] = "true"
            self.assertTrue(security_utils.is_ipv6_disabled())
            os.environ.pop("POLYPRESS_DISABLE_IPV6", None)
            self.assertTrue(security_utils.is_ipv6_disabled())

            # 3. socket.getaddrinfo wrapper forces AF_INET for outbound lookups, preserves AF_UNSPEC for AI_PASSIVE
            captured_calls = []

            def _fake_orig_gai(host, port, family=0, type=0, proto=0, flags=0):
                captured_calls.append((host, port, family, flags))
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 0))]

            with patch.object(security_utils, "_ORIG_SOCKET_GETADDRINFO", side_effect=_fake_orig_gai):
                socket.getaddrinfo("example.com", 25)
                socket.getaddrinfo(None, 8000, 0, socket.SOCK_STREAM, 0, socket.AI_PASSIVE)
            self.assertEqual(captured_calls[0][2], socket.AF_INET)
            self.assertEqual(captured_calls[1][2], socket.AF_UNSPEC)

            # 4. resolve_safe_mx_ips & resolve_safe_url_ips filter IPv6, reject pure-IPv6 literals, preserve SSRF checks
            with patch(
                "security_utils._resolve_host_ips",
                return_value=[
                    ipaddress.ip_address("142.250.80.26"),
                    ipaddress.ip_address("2607:f8b0:4004:c07::1a"),
                ],
            ):
                ok_mx, _reason_mx, mx_ips = security_utils.resolve_safe_mx_ips("gmail-smtp-in.l.google.com")
                self.assertTrue(ok_mx)
                self.assertEqual(mx_ips, ["142.250.80.26"])

                ok_url, _reason_url, url_ips = security_utils.resolve_safe_url_ips("https://example.com/hook")
                self.assertTrue(ok_url)
                self.assertEqual(url_ips, ["142.250.80.26"])

            ok_v6_only, reason_v6_only, ips_v6_only = security_utils.resolve_safe_mx_ips("2607:f8b0:4004:c07::1a")
            self.assertFalse(ok_v6_only)
            self.assertIn("IPv6 is disabled", reason_v6_only)
            self.assertEqual(ips_v6_only, [])

            ok_loop, reason_loop = security_utils.is_safe_outbound_url("http://[::1]/")
            self.assertFalse(ok_loop)
            self.assertIn("blocked", reason_loop.lower())
            self.assertNotIn("ipv6 is disabled", reason_loop.lower())

            # 5. send_direct_mta skips IPv6 MX IPs when disable_ipv6=True
            item = SimpleNamespace(
                id=999,
                tenant_id=1,
                campaign_id=0,
                subscriber_id=0,
                email="user@gmail.com",
                subject="IPv6 test",
                body_html="<p>Hi</p>",
            )
            tenant = SimpleNamespace(
                id=1,
                name="TestTenant",
                dkim_domain="alpha.example.org",
                dkim_selector="polypress",
                dkim_private_key=None,
                mta_from_prefix="noreply",
                bounce_email=None,
                verp_enabled=False,
                direct_send_opportunistic_tls=True,
                smtp_host=None,
            )
            attempted_ips = []

            def _fake_smtp_skip_v6(host, port, timeout=15.0):
                attempted_ips.append(host)
                raise OSError(errno.ENETUNREACH, "Network is unreachable")

            with patch("sending_worker.get_mx_records", return_value=["gmail-smtp-in.l.google.com"]), \
                 patch(
                     "sending_worker.resolve_safe_mx_ips",
                     return_value=(True, "", ["142.250.80.26", "2607:f8b0:4004:c07::1a"]),
                 ), \
                 patch("sending_worker.smtplib.SMTP", side_effect=_fake_smtp_skip_v6):
                ok_send, _tr, _code, _msg, _b = sending_worker.send_direct_mta(item, tenant)
                self.assertFalse(ok_send)
            self.assertEqual(attempted_ips, ["142.250.80.26"])

            # 5b. With disable_ipv6=False, IPv6 ENETUNREACH/EADDRNOTAVAIL does not overwrite a real IPv4 SMTP error
            security_utils.set_runtime_disable_ipv6(False)
            import smtplib as _smtplib

            for v6_errno in (errno.ENETUNREACH, errno.EADDRNOTAVAIL):
                def _fake_smtp_preserve(host, port, timeout=15.0, _e=v6_errno):
                    if ":" in host:
                        raise OSError(_e, "IPv6 unavailable")
                    raise _smtplib.SMTPResponseException(421, b"Try again later")

                with patch("sending_worker.get_mx_records", return_value=["gmail-smtp-in.l.google.com"]), \
                     patch(
                         "sending_worker.resolve_safe_mx_ips",
                         return_value=(True, "", ["142.250.80.26", "2607:f8b0:4004:c07::1a"]),
                     ), \
                     patch("sending_worker.smtplib.SMTP", side_effect=_fake_smtp_preserve):
                    ok_send2, is_tr2, code2, msg2, _b2 = sending_worker.send_direct_mta(item, tenant)
                    self.assertFalse(ok_send2)
                    self.assertTrue(is_tr2)
                    self.assertEqual(code2, 421)
                    self.assertIn("Try again later", msg2)

            # 6. Admin UI & JS wire disable_ipv6 and disable_ipv6_env_locked
            with open(os.path.join(BACKEND_DIR, "static", "templates", "admin.html"), "r", encoding="utf-8") as f:
                admin_html = f.read()
            self.assertIn("disable_ipv6", admin_html)
            self.assertIn("disable_ipv6_env_locked", admin_html)
            with open(os.path.join(BACKEND_DIR, "static", "app.js"), "r", encoding="utf-8") as f:
                app_js = f.read()
            self.assertIn("disable_ipv6", app_js)
            self.assertIn("disable_ipv6_env_locked", app_js)

            # 7. probe_ipv6_outbound_available detects ENETUNREACH / EADDRNOTAVAIL and healthy global IPv6
            def _make_fake_sock_cls(connect_side_effect=None, getsockname_ip="2001:db8:1234::1"):
                class _FakeSock:
                    def __init__(self, *a, **kw):
                        pass
                    def settimeout(self, t):
                        pass
                    def connect(self, addr):
                        if connect_side_effect:
                            connect_side_effect(addr)
                    def getsockname(self):
                        return (getsockname_ip, 12345, 0, 0)
                    def close(self):
                        pass
                return _FakeSock

            for probe_err in (errno.ENETUNREACH, errno.EADDRNOTAVAIL):
                def _fail_connect(_addr, _e=probe_err):
                    raise OSError(_e, "IPv6 unavailable")
                with patch("security_utils.socket.has_ipv6", True), \
                     patch("security_utils.socket.socket", _make_fake_sock_cls(connect_side_effect=_fail_connect)):
                    ok_p, reason_p = security_utils.probe_ipv6_outbound_available()
                    self.assertFalse(ok_p)
                    self.assertIn("No outbound IPv6 route", reason_p)

            with patch("security_utils.socket.has_ipv6", True), \
                 patch("security_utils.socket.socket", _make_fake_sock_cls(getsockname_ip="2606:4700:4700::2")):
                ok_p_good, reason_p_good = security_utils.probe_ipv6_outbound_available()
                self.assertTrue(ok_p_good)
                self.assertIn("verified", reason_p_good.lower())

            # 8. seed_bootstrap_data auto-disables when disable_ipv6 is NULL and leaves explicit False untouched
            gs = db.query(db_mod.GlobalSettings).first()
            gs.disable_ipv6 = None
            db.commit()
            with patch("security_utils.probe_ipv6_outbound_available", return_value=(False, "No route")):
                main_mod.seed_bootstrap_data()
            db.expire_all()
            gs = db.query(db_mod.GlobalSettings).first()
            self.assertIs(gs.disable_ipv6, True)
            self.assertTrue(security_utils.is_ipv6_disabled())

            gs.disable_ipv6 = False
            db.commit()
            with patch("security_utils.probe_ipv6_outbound_available", return_value=(False, "No route")):
                main_mod.seed_bootstrap_data()
            db.expire_all()
            gs = db.query(db_mod.GlobalSettings).first()
            self.assertIs(gs.disable_ipv6, False)
            self.assertFalse(security_utils.is_ipv6_disabled())

            # 9. parse_smtp_exception classifies ENETUNREACH/EADDRNOTAVAIL as transient 451 with IPv6 hint
            for net_err in (errno.ENETUNREACH, errno.EADDRNOTAVAIL):
                is_tr, code, msg, is_b = sending_worker.parse_smtp_exception(OSError(net_err, "unreachable"))
                self.assertTrue(is_tr)
                self.assertEqual(code, 451)
                self.assertIn("Disable IPv6", msg)
                self.assertFalse(is_b)

            # 10. Multi-MX send_direct_mta skips IPv6 on mx2 after mx1 IPv6 fails with Errno 101
            security_utils.set_runtime_disable_ipv6(False)
            multi_mx_calls = []

            def _fake_multi_mx_smtp(host, port, timeout=15.0):
                multi_mx_calls.append(host)
                if ":" in host:
                    raise OSError(errno.ENETUNREACH, "Network is unreachable")
                raise _smtplib.SMTPResponseException(421, b"Temporary deferral")

            with patch("sending_worker.get_mx_records", return_value=["mx1.example.net", "mx2.example.net"]), \
                 patch(
                     "sending_worker.resolve_safe_mx_ips",
                     side_effect=lambda h: (
                         (True, "", ["142.250.80.26", "2607:f8b0:4004:c07::1a"])
                         if h == "mx1.example.net"
                         else (True, "", ["142.250.80.27", "2607:f8b0:4004:c07::1b"])
                     ),
                 ), \
                 patch("sending_worker.smtplib.SMTP", side_effect=_fake_multi_mx_smtp):
                ok_mm, tr_mm, code_mm, msg_mm, _b_mm = sending_worker.send_direct_mta(item, tenant)
                self.assertFalse(ok_mm)
                self.assertTrue(tr_mm)
                self.assertEqual(code_mm, 421)
                self.assertIn("Temporary deferral", msg_mm)
            self.assertEqual(
                multi_mx_calls,
                ["142.250.80.26", "2607:f8b0:4004:c07::1a", "142.250.80.27"],
            )

            # 11. _pinned_urllib3_create_connection tries IPv4 first and preserves IPv4 timeout over IPv6 Errno 101
            conn_attempts = []

            def _fake_orig_create_conn(address, *a, **kw):
                ip_val = address[0]
                conn_attempts.append(ip_val)
                if ":" in ip_val:
                    raise OSError(errno.ENETUNREACH, "Network is unreachable")
                raise TimeoutError("IPv4 connect timed out")

            with patch.object(security_utils, "_ORIG_URLLIB3_CREATE_CONNECTION", side_effect=_fake_orig_create_conn), \
                 security_utils.pinned_outbound_dns("dual.example.com", ["2607:f8b0:4004:c07::1a", "142.250.80.26"]):
                with self.assertRaises(TimeoutError):
                    security_utils._pinned_urllib3_create_connection(("dual.example.com", 443))
            self.assertEqual(conn_attempts, ["142.250.80.26", "2607:f8b0:4004:c07::1a"])
        finally:
            if saved_env is None:
                os.environ.pop("POLYPRESS_DISABLE_IPV6", None)
            else:
                os.environ["POLYPRESS_DISABLE_IPV6"] = saved_env
            gs = db.query(db_mod.GlobalSettings).first()
            if gs:
                gs.disable_ipv6 = saved_db_val
                db.commit()
            security_utils.set_runtime_disable_ipv6(saved_db_val)
            db.close()


if __name__ == "__main__":
    unittest.main()
