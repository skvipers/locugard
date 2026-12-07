"""Online session checks for services delivering private data or executing an approval."""
import http.client
import json
import ssl
from urllib.parse import urlsplit


class ServiceSessionDenied(Exception):
    """No current authorization. The caller must stop the protected operation."""


class ServiceSessionClient:
    def __init__(self, origin: str, *, audience: str, service_token: str,
                 ssl_context: ssl.SSLContext | None = None, timeout: float = 3):
        url = urlsplit(origin)
        if (url.scheme != "https" or not url.hostname or url.username or url.password
                or url.path not in ("", "/") or url.query or url.fragment):
            raise ValueError("Expected an HTTPS origin")
        self.host, self.port = url.hostname, url.port
        self.audience = audience
        self._service_token = service_token
        self._tls = ssl_context or ssl.create_default_context()
        if self._tls.verify_mode != ssl.CERT_REQUIRED or not self._tls.check_hostname:
            raise ValueError("TLS certificate and hostname verification are required")
        self.timeout = timeout

    def require_active(self, token: str, *, peer_ip: str, action_min_mode: int = 1) -> dict:
        """Check immediately before delivery/execution. Callers enforce resource ACLs and consent."""
        conn = http.client.HTTPSConnection(self.host, self.port, context=self._tls, timeout=self.timeout)
        try:
            body = json.dumps({"token": token, "audience": self.audience, "peer_ip": peer_ip,
                               "action_min_mode": action_min_mode, "touch_activity": True})
            conn.request("POST", "/api/service/introspect", body=body, headers={
                "Authorization": "Bearer " + self._service_token, "Content-Type": "application/json",
            })
            response = conn.getresponse()
            if response.status != 200:
                raise ServiceSessionDenied("introspection_failed")
            result = json.loads(response.read(65537))
            if (not isinstance(result, dict) or result.get("active") is not True
                    or result.get("audience") != self.audience
                    or not all(isinstance(result.get(k), str) and result[k] for k in ("account_id", "role", "session_id"))
                    or type(result.get("effective_mode")) is not int or result["effective_mode"] < action_min_mode):
                raise ServiceSessionDenied("session_denied")
            return result
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise ServiceSessionDenied("introspection_unavailable") from exc
        finally:
            conn.close()
