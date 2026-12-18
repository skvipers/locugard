"""Регрессионные тесты по итогам финального L4-аудита (CRIT-01 .. CRIT-10, MED-01 .. MED-09)."""
from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from tests.test_auth_scenarios import _provision, _cose_key
from locugard.auth_channels import AuthChannels
from locugard.auth_permissions import AuthPermissionsBridge
from locugard.auth_service import AuthError, AuthService, resolve_network_zone
from locugard.auth_store import AuthStore
from locugard.permissions_adapter import LocalPermissions
from tests.test_auth_scenarios import HAS_WEB, _gen_ec_key, _make_assert, _make_reg, _sign_ec


class TestAuditRegressionsStdlib(unittest.TestCase):
    def test_revocation_pages_preserve_visible_events_and_global_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AuthStore(Path(tmp) / "data")
            with store.transaction() as conn:
                seqs = [store.record_revocation_event_conn(conn, "session_closed", reason="test", audience=aud)
                        for aud in ("other", "other", "mine", None, "mine")]
            cursor = 0
            seen = []
            for _ in range(3):
                page = store.list_revocation_events(since_seq=cursor, limit=1, allowed_audiences={"mine"})
                cursor = page[0]["seq"]
                seen.append(cursor)
            self.assertEqual(seen, seqs[2:])
            self.assertFalse(store.list_revocation_events(since_seq=cursor, allowed_audiences={"mine"}))

    def test_service_check_fails_closed_when_authority_unreachable(self):
        from unittest.mock import patch
        from locugard.service_client import ServiceSessionClient, ServiceSessionDenied
        client = ServiceSessionClient("https://locugard.invalid", audience="example", service_token="test")
        with patch("http.client.HTTPSConnection.request", side_effect=TimeoutError):
            with self.assertRaises(ServiceSessionDenied):
                client.require_active("test", peer_ip="127.0.0.1")

    def test_crit02_rightmost_untrusted_xff(self) -> None:
        # Клиент подставил 192.168.10.20 слева, прокси дописал 203.0.113.5 справа
        self.assertEqual(
            resolve_network_zone("127.0.0.1", ["192.168.10.0/24"], ["127.0.0.1/32"], "192.168.10.20, 203.0.113.5"),
            "outside_lan",
        )
        # Цепочка из двух доверенных прокси -> берём 192.168.10.55
        self.assertEqual(
            resolve_network_zone("10.0.0.2", ["192.168.10.0/24"], ["10.0.0.0/24"], "192.168.10.55, 10.0.0.1"),
            "lan",
        )

    def test_crit03_persistent_pepper_across_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            s1 = AuthStore(data_dir)
            s2 = AuthStore(data_dir, allow_create_pepper=False)
            self.assertEqual(s1.pepper, s2.pepper)


@unittest.skipUnless(HAS_WEB, "Требуется опциональный extra [web]")
class TestAuditRegressionsFull(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name) / "data"
        self.rp_id = "localhost"
        self.origin = "https://localhost:8443"
        self.store = AuthStore(self.data_dir)
        self.store.update_server_policy(allowed_networks=["192.168.10.0/24", "127.0.0.0/8"])
        self.auth = AuthService(self.store, rp_id=self.rp_id, expected_origin=self.origin)
        self.ch = AuthChannels(self.store, self.auth)
        self.perms = LocalPermissions(self.data_dir)
        self.bridge = AuthPermissionsBridge(self.store, self.auth, self.perms)

        self.owner_k, _ = _gen_ec_key()
        _provision(self.store, _cose_key(self.owner_k))
        self.owner_cid = os.urandom(32)
        b = self.auth.bootstrap_owner_begin("Alice")
        boot = self.auth.bootstrap_owner_complete(
            challenge_id=b["challenge_id"], display_name="Alice", device_name="Owner-HW",
            credential_payload=_make_reg(b["options"]["challenge"], self.origin, self.rp_id, self.owner_k, self.owner_cid),
            hardware_binding=True,
        )
        self.owner_id = boot["account_id"]

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def owner_session(self):
        options = self.auth.login_begin()
        result = self.auth.login_verify(challenge_id=options["challenge_id"], peer_ip="127.0.0.1",
            credential_payload=_make_assert(options["options"]["challenge"], self.origin, self.rp_id,
                                            self.owner_k, self.owner_cid, 2))
        token = result["session_token"]
        return token, self.auth.verify_browser_session(token, peer_ip="127.0.0.1")

    def test_challenge_limits_are_scoped_by_operation_and_source(self):
        source = "192.168.10.30"
        device = self.store.list_devices(self.owner_id)[0]["device_id"]
        for issue in (
            lambda ip: self.auth.login_begin(source_key=ip),
            lambda ip: self.ch.app_login_begin(device_id=device, source_key=ip),
            lambda ip: self.ch.recovery_begin(account_id=self.owner_id, source_ip=ip),
        ):
            for _ in range(10):
                issue(source)
            with self.assertRaisesRegex(AuthError, "rate_limited") as denied:
                issue(source)
            self.assertEqual(denied.exception.status_code, 429)
            self.assertIn("challenge_id", issue("192.168.10.31"))

    def test_recovery_code_rotation_rechecks_context_before_revoking_old_set(self):
        _, ctx = self.owner_session()
        issued = self.ch.generate_recovery_codes(ctx)
        status = self.store.owner_security_status(ctx.account_id)
        self.assertEqual(status["recovery_codes"], 10)
        self.assertEqual(status["events"][0]["kind"], "recovery_generated")
        self.assertEqual(set(status["events"][0]), {"kind", "latest"})
        with self.store.transaction() as conn:
            conn.execute("UPDATE accounts SET role='member' WHERE account_id=?", (ctx.account_id,))
        with self.assertRaisesRegex(AuthError, "owner_required"):
            self.ch.generate_recovery_codes(ctx)
        with self.store.transaction() as conn:
            conn.execute("UPDATE accounts SET role='owner' WHERE account_id=?", (ctx.account_id,))
        self.store.update_server_policy(min_mode=3)
        with self.assertRaisesRegex(AuthError, "second_approval_required"):
            self.ch.generate_recovery_codes(ctx)
        self.store.revoke_device_cascade(ctx.device_id, "lost")
        with self.assertRaises(AuthError):
            self.ch.generate_recovery_codes(ctx)
        with self.store.readonly() as conn:
            rows = conn.execute("SELECT set_id FROM recovery_codes WHERE state='active'").fetchall()
        self.assertEqual([r[0] for r in rows], [issued["set_id"]] * 10)

    def test_dispatch_outcome_is_recorded_after_callback_and_never_retried(self):
        from unittest.mock import patch
        token, ctx = self.owner_session()

        def run():
            with self.store.readonly() as conn:
                row = conn.execute("SELECT state,executed_at FROM action_approvals WHERE approval_id=?",
                                   (approval["approval_id"],)).fetchone()
            self.assertEqual(tuple(row), ("executing", None))
            return "done"

        def request():
            return self.bridge.request_dangerous_action(ctx, action_type="web.demo", description="Save",
                resource_scope=f"personal:{self.owner_id}", payload={}, run=run)

        def confirm(approval):
            return self.bridge.confirm_and_execute(session_token=token, peer_ip="127.0.0.1",
                approval_id=approval["approval_id"], expected_digest=approval["action_digest"])

        for expected in ("executed", "failed", "unknown"):
            approval = request()
            if expected == "failed":
                self.perms.pending.clear()  # a restarted local dispatcher has no pending callback
            if expected == "unknown":
                with patch.object(self.perms, "confirm", side_effect=RuntimeError("dispatcher disconnected")):
                    with self.assertRaises(RuntimeError):
                        confirm(approval)
            else:
                confirm(approval)
            with self.store.readonly() as conn:
                state, finished = conn.execute("SELECT state,executed_at FROM action_approvals WHERE approval_id=?",
                                               (approval["approval_id"],)).fetchone()
            self.assertEqual(state, expected)
            self.assertEqual(finished is not None, expected == "executed")
            with self.assertRaises(AuthError):
                confirm(approval)

    def test_console_passkey_recovery_preserves_owner_id_and_consumes_challenge(self):
        new_key, _ = _gen_ec_key()
        new_id = os.urandom(32)
        options = self.auth.console_recover_passkey_begin(self.owner_id)
        args = dict(account_id=self.owner_id, challenge_id=options["challenge_id"], device_name="Replacement",
                    passkey_registration=_make_reg(options["options"]["challenge"], self.origin, self.rp_id, new_key, new_id))
        self.store.update_server_policy(min_mode=3)
        with self.assertRaisesRegex(AuthError, "hardware_key_required"):
            self.ch.console_recover_owner(**args)
        self.assertTrue(self.store.has_active_owner_with_key())
        _provision(self.store, _cose_key(new_key))
        self.ch.console_recover_owner(**args)
        with self.assertRaisesRegex(AuthError, "invalid_challenge"):
            self.ch.console_recover_owner(**args)
        opt = self.auth.login_begin()
        result = self.auth.login_verify(challenge_id=opt["challenge_id"], peer_ip="127.0.0.1",
            credential_payload=_make_assert(opt["options"]["challenge"], self.origin, self.rp_id, new_key, new_id, 2))
        self.assertEqual(result["account_id"], self.owner_id)

    def test_backup_eligible_without_backup_never_counts_as_hardware(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = AuthStore(Path(tmp))
            auth = AuthService(store, rp_id=self.rp_id, expected_origin=self.origin)
            key, _ = _gen_ec_key()
            _provision(store, _cose_key(key))
            options = auth.bootstrap_owner_begin("Owner")
            result = auth.bootstrap_owner_complete(
                challenge_id=options["challenge_id"], display_name="Owner", device_name="Passkey",
                credential_payload=_make_reg(options["options"]["challenge"], self.origin, self.rp_id,
                                             key, os.urandom(32), backup_eligible=True),
                hardware_binding=True,
            )
            self.assertFalse(store.list_devices(result["account_id"])[0]["hardware_binding"])

    def test_apogeus_android_passkey_origin_and_private_diagnostics(self):
        # 32 zero bytes encode as 43 unpadded 'A' characters.
        android = "android:apk-key-hash:" + "A" * 43
        other = "android:apk-key-hash:" + "AQ" + "A" * 41
        configured = AuthChannels(self.store, self.auth, apogeus_android_cert_sha256=":".join(["00"] * 32))
        with self.assertRaises(ValueError):
            AuthChannels(self.store, self.auth, apogeus_android_cert_sha256=android)
        app_key, pub = _gen_ec_key()
        device = self.ch.register_app_device_direct(account_id=self.owner_id, device_name="Android", public_key_pem=pub)
        device_id = device["device_id"]

        def login(channels, origin, audience="apogeus", **overrides):
            opt = channels.app_login_begin(device_id=device_id)
            msg = f"locugard:app_login:{self.rp_id}:{device_id}:".encode() + bytes.fromhex(opt["challenge_hex"])
            params = dict(chal_b64=opt["passkey_options"]["challenge"], origin=origin, rp_id=self.rp_id,
                          priv=self.owner_k, cred_id=self.owner_cid, count=2)
            params.update(overrides)
            return channels.app_login_verify(challenge_id=opt["challenge_id"], device_id=device_id,
                                             signature=_sign_ec(app_key, msg), passkey_assertion=_make_assert(**params),
                                             audience=audience, peer_ip="127.0.0.1")

        for channels, origin, audience, overrides, category in [
            (self.ch, android, "apogeus", {}, "passkey_origin_mismatch"),
            (configured, other, "apogeus", {}, "passkey_origin_mismatch"),
            (configured, android, "docalaizer", {}, "passkey_origin_mismatch"),
            (configured, android, "apogeus", {"cred_id": os.urandom(32)}, "active_account_passkey_not_found"),
            (configured, android, "apogeus", {"uv": False}, "passkey_assertion_invalid"),
            (configured, android, "apogeus", {"rp_id": "other.example"}, "passkey_assertion_invalid"),
            (configured, android, "apogeus", {"priv": app_key}, "passkey_assertion_invalid"),
            (configured, android, "apogeus", {"chal_b64": "AAAA"}, "passkey_assertion_invalid"),
        ]:
            with self.subTest(origin=origin, audience=audience, category=category):
                with self.assertRaises(AuthError) as denied:
                    login(channels, origin, audience, **overrides)
                self.assertEqual((denied.exception.status_code, denied.exception.code), (403, "user_verification_required"))
                event = json.loads(self.store.audit_path.read_text(encoding="utf-8").splitlines()[-1])
                self.assertEqual(event["event_type"], "app_login_denied")
                self.assertEqual(event["meta"], {"uv_failure": category})

        session = login(configured, android)
        with self.store.readonly() as conn:
            method, aud = conn.execute("SELECT auth_method, audience FROM sessions WHERE session_id=?",
                                       (session["session_id"],)).fetchone()
        self.assertEqual((method, aud), ("app_passkey_uv", "apogeus"))
        for origin in (android, self.origin):
            opt = self.auth.login_begin()
            assertion = _make_assert(opt["options"]["challenge"], origin, self.rp_id, self.owner_k, self.owner_cid, 3)
            if origin == android:
                with self.assertRaises(AuthError):
                    self.auth.login_verify(challenge_id=opt["challenge_id"], credential_payload=assertion, peer_ip="127.0.0.1")
            else:
                self.assertIn("session_token", self.auth.login_verify(challenge_id=opt["challenge_id"],
                              credential_payload=assertion, peer_ip="127.0.0.1"))

    def test_native_passkey_proof_and_revocation_without_events(self):
        app_key, app_pub = _gen_ec_key()
        dev = self.ch.register_app_device_direct(account_id=self.owner_id, device_name="App",
                                                 public_key_pem=app_pub, hardware_binding=True)
        device_id = dev["device_id"]
        with self.store.readonly() as conn:
            self.assertFalse(conn.execute("SELECT hardware_binding FROM devices WHERE device_id=?",
                                          (device_id,)).fetchone()[0])

        def login(assertion_factory=None):
            options = self.ch.app_login_begin(device_id=device_id)
            signature = _sign_ec(app_key, f"locugard:app_login:{self.rp_id}:{device_id}:".encode()
                                 + bytes.fromhex(options["challenge_hex"]))
            assertion = assertion_factory(options["passkey_options"]["challenge"]) if assertion_factory else None
            return self.ch.app_login_verify(challenge_id=options["challenge_id"], device_id=device_id,
                                            signature=signature, user_verified=True, passkey_assertion=assertion,
                                            peer_ip="127.0.0.1")

        with self.assertRaisesRegex(AuthError, "user_verification_required"):
            login()
        with self.assertRaisesRegex(AuthError, "user_verification_required"):
            login(lambda c: _make_assert(c, self.origin, self.rp_id, self.owner_k, self.owner_cid, 2, uv=False))
        session = login(lambda c: _make_assert(c, self.origin, self.rp_id, self.owner_k, self.owner_cid, 2))
        token = session["access_token"]
        ctx = self.auth.verify_session(token, peer_ip="127.0.0.1")
        with self.assertRaisesRegex(AuthError, "browser_session_required"):
            self.auth.verify_browser_session(token, peer_ip="127.0.0.1")
        executed = []
        approval = self.bridge.request_dangerous_action(ctx, action_type="web.demo", description="Save",
                    resource_scope=f"personal:{self.owner_id}", payload={}, run=lambda: executed.append(1))
        web_device = next(d for d in self.store.list_devices(self.owner_id) if d["kind"] == "web_profile")
        self.store.revoke_device_cascade(web_device["device_id"], "lost")
        with self.assertRaises(AuthError):
            self.bridge.confirm_and_execute(session_token=token, verified_ctx=ctx, peer_ip="127.0.0.1",
                                            approval_id=approval["approval_id"], expected_digest=approval["action_digest"])
        self.assertEqual(executed, [])
        self.assertFalse(self.ch.introspect_token(access_token=token, expected_audience="locugard")["active"])
        with self.assertRaises(AuthError):
            self.ch.app_refresh(refresh_token=session["refresh_token"], peer_ip="127.0.0.1")

    def test_crit01_challenge_invalidation_and_session_expiry_commit_to_db(self) -> None:
        # Ошибка подписи в reauth_verify ОБЯЗАНА закоммитить state='invalidated' в БД!
        opt = self.auth.login_begin(source_key="192.168.10.1")
        lg = self.auth.login_verify(
            challenge_id=opt["challenge_id"],
            credential_payload=_make_assert(opt["options"]["challenge"], self.origin, self.rp_id, self.owner_k, self.owner_cid, 2),
            peer_ip="192.168.10.1",
        )
        ctx = self.auth.verify_session(lg["session_token"], peer_ip="192.168.10.1")
        ro = self.auth.reauth_begin(ctx)
        with self.assertRaises(AuthError):
            self.auth.reauth_verify(
                ctx, challenge_id=ro["challenge_id"],
                credential_payload=_make_assert(ro["options"]["challenge"], "https://evil.example", "evil.example", self.owner_k, self.owner_cid, 3),
            )
        with self.store.readonly() as conn:
            st = conn.execute("SELECT state FROM challenges WHERE challenge_id = ?", (ro["challenge_id"],)).fetchone()[0]
        self.assertEqual(st, "invalidated")

        # Истёкшая сессия в verify_session ОБЯЗАНА закоммитить state='expired' в БД!
        with self.store.transaction() as conn:
            conn.execute("UPDATE sessions SET absolute_expires_at = ? WHERE session_id = ?", (time.time() - 5, lg["session_id"]))
        with self.assertRaises(AuthError) as cm:
            self.auth.verify_session(lg["session_token"], peer_ip="192.168.10.1")
        self.assertEqual(cm.exception.code, "session_expired")
        with self.store.readonly() as conn:
            sst = conn.execute("SELECT state FROM sessions WHERE session_id = ?", (lg["session_id"],)).fetchone()[0]
        self.assertEqual(sst, "expired")

    def test_crit06_telegram_rejected_as_second_owner_in_mode3_recovery(self) -> None:
        # Два owner, режим 3: Telegram-верификация второго owner НЕ принимается в recovery_confirm!
        o2_id = self.store.create_account("Owner2", "owner")["account_id"]
        o_opt = self.auth.login_begin(source_key="192.168.10.2")
        o_lg = self.auth.login_verify(challenge_id=o_opt["challenge_id"], credential_payload=_make_assert(o_opt["options"]["challenge"], self.origin, self.rp_id, self.owner_k, self.owner_cid, 2), peer_ip="192.168.10.2")
        o_ctx = self.auth.verify_session(o_lg["session_token"], peer_ip="192.168.10.2")
        # Активируем аппаратный ключ для owner2
        p2, pub2 = _gen_ec_key()
        _provision(self.store, pub2)
        self.ch.register_app_device_direct(account_id=o2_id, device_name="O2-HW", public_key_pem=pub2, hardware_binding=True)
        # Выпускаем recovery-коды для owner1, затем включаем режим 3
        rc_set = self.ch.generate_recovery_codes(o_ctx)
        self.ch.change_server_policy(o_ctx, min_mode=3)

        # Создаём подложную Telegram-верификацию от owner2
        now = time.time()
        with self.store.transaction() as conn:
            conn.execute("INSERT INTO external_identities (identity_id, account_id, provider, provider_subject, verification_method, verified_at, state, bound_at) VALUES ('ext_o2', ?, 'telegram', '555002', 'test', ?, 'active', ?)", (o2_id, now, now))
            conn.execute("INSERT INTO identity_verifications (verification_id, account_id, channel, external_identity_id, method, verified_at, assurance_level, purpose) VALUES ('ver_tg_o2', ?, 'telegram', 'ext_o2', 'telegram_bound_callback', ?, 2, 'device_enrollment')", (o2_id, now))

        nk, npub = _gen_ec_key()
        _provision(self.store, npub)
        rb = self.ch.recovery_begin(account_id=self.owner_id, source_ip="192.168.10.2")
        sub = self.ch.recovery_submit_code(
            account_id=self.owner_id, recovery_code=rc_set["codes"][0], challenge_id=rb["challenge_id"],
            new_public_key_pem=npub, pop_signature=_sign_ec(nk, f"locugard:recovery:{self.rp_id}:{self.owner_id}:".encode() + bytes.fromhex(rb["challenge_hex"])),
            device_name="Rec-HW", origin=self.origin, hardware_binding=True, source_ip="192.168.10.2",
        )
        cmsg = f"locugard:recovery_confirm:{sub['recovery_request_id']}:{sub['revocation_scope']}:".encode() + bytes.fromhex(sub["confirm_challenge_hex"])
        with self.assertRaises(AuthError) as cm:
            self.ch.recovery_confirm(
                recovery_request_id=sub["recovery_request_id"], confirm_signature=_sign_ec(nk, cmsg),
                origin=self.origin, second_verification_id="ver_tg_o2",
            )
        self.assertEqual(cm.exception.code, "second_approval_channel_forbidden")

        kwargs = dict(recovery_request_id=sub["recovery_request_id"], confirm_signature=_sign_ec(nk, cmsg),
                      origin=self.origin)
        with self.assertRaises(AuthError) as required:
            self.ch.recovery_confirm(**kwargs)
        from locugard.auth_service import approval_digest
        intent = required.exception.approval
        wrong = self.auth.create_console_verification(o2_id, "second_approval",
                    target_digest=approval_digest(dict(intent, request_id="other")))
        with self.assertRaisesRegex(AuthError, "second_approval_target_mismatch"):
            self.ch.recovery_confirm(**kwargs, second_verification_id=wrong)
        ordinary = self.auth.create_console_verification(o2_id, "login", target_digest=approval_digest(intent))
        with self.assertRaisesRegex(AuthError, "second_approval_target_mismatch"):
            self.ch.recovery_confirm(**kwargs, second_verification_id=ordinary)
        valid = self.auth.create_console_verification(o2_id, "second_approval", target_digest=approval_digest(intent))
        self.assertEqual(self.ch.recovery_confirm(**kwargs, second_verification_id=valid)["state"], "completed")

    def test_crit07_readonly_forbidden_from_dangerous_actions_and_crit09_logout(self) -> None:
        ro_id = self.store.create_account("Viewer", "readonly")["account_id"]
        rk, rpub = _gen_ec_key()
        _provision(self.store, rpub, hardware=False)
        rdev = self.ch.register_app_device_direct(account_id=ro_id, device_name="RO-App", public_key_pem=rpub, hardware_binding=False)
        c = self.ch.app_login_begin(device_id=rdev["device_id"])
        sig = _sign_ec(rk, f"locugard:app_login:{self.rp_id}:{rdev['device_id']}:".encode() + bytes.fromhex(c["challenge_hex"]))
        lg = self.ch.app_login_verify(challenge_id=c["challenge_id"], device_id=rdev["device_id"], signature=sig, user_verified=True, peer_ip="192.168.10.3")
        rctx = self.auth.verify_session(lg["access_token"], peer_ip="192.168.10.3")
        with self.assertRaises(AuthError) as cm:
            self.bridge.request_dangerous_action(
                rctx, action_type="web.demo", description="Запрещено readonly", resource_scope=f"personal:{ro_id}",
                payload={"x": 1}, run=lambda: "never",
            )
        self.assertEqual(cm.exception.code, "readonly_forbidden")

        # CRIT-10: истёкший 10-минутный access_token отклоняется даже при живой сессии!
        with self.store.transaction() as conn:
            conn.execute("UPDATE sessions SET access_token_expires_at = ? WHERE session_id = ?", (time.time() - 1, lg["session_id"]))
        with self.assertRaises(AuthError) as cm_at:
            self.auth.verify_session(lg["access_token"], peer_ip="192.168.10.3")
        self.assertEqual(cm_at.exception.code, "access_token_expired")

        # CRIT-10: в режиме 3 программный ключ (hardware_binding=0) не может ротировать refresh!
        self.store.update_server_policy(min_mode=3)
        with self.assertRaises(AuthError) as cm_hw:
            self.ch.app_refresh(refresh_token=lg["refresh_token"], peer_ip="192.168.10.3")
        self.assertEqual(cm_hw.exception.code, "hardware_key_required")


if __name__ == "__main__":
    unittest.main()
