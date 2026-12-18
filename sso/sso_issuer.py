import base64
import hashlib
import html
import json
import logging
import os
import re
import secrets
import ssl
import subprocess
import time
from functools import partial
from http import HTTPStatus
from http.client import HTTPSConnection, HTTPException
from http.cookies import SimpleCookie, CookieError
from pathlib import Path
from urllib.parse import parse_qs, quote_plus, urlencode, urlsplit

import jwt
from jwt.algorithms import RSAAlgorithm

from issuer_common import audit_requests, issue_kubeconfig, load_config, log_startup, page, serve_backend, valid_username


LOG = logging.getLogger(__name__)
VERSION = "v1.4.0"
SUBJECT = re.compile(r"[\x21-\x7e]{1,255}")
COOKIE = "kubeconfig-sso"


def endpoint(url):
    """Разобрать URL (str) провайдера и вернуть SplitResult либо вызвать ValueError."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.fragment:
        raise ValueError("Invalid OIDC endpoint")
    return parts


class Provider:
    """Клиент одного доверенного OIDC-провайдера с Authorization Code и PKCE."""

    def __init__(self, settings, origin):
        """Прочитать настройки SSO (SectionProxy) и адрес сайта (str).

        Ошибки настроек и обнаружения провайдера прерывают запуск.
        """
        self.issuer = settings["issuer"]
        self.client = settings["client_id"]
        self.scope = settings["scope"]
        secret = settings["client_secret"]
        if (not self.client or secret in ("", "CHANGE_ME") or "openid" not in self.scope.split()
                or endpoint(self.issuer).query):
            raise ValueError("Invalid [sso] configuration")
        self.callback = origin + "/callback"
        credentials = quote_plus(self.client) + ":" + quote_plus(secret)
        self.basic = "Basic " + base64.b64encode(credentials.encode()).decode()
        self.tls = ssl.create_default_context(cafile=settings["ca_cert"])
        metadata = self.fetch(self.issuer.rstrip("/") + "/.well-known/openid-configuration")
        if metadata["issuer"] != self.issuer:
            raise ValueError("Unexpected OIDC issuer")
        self.authorize = metadata["authorization_endpoint"]
        self.token = metadata["token_endpoint"]
        self.jwks = metadata["jwks_uri"]
        for url in (self.authorize, self.token, self.jwks):
            endpoint(url)

    def fetch(self, url, form=None):
        """Получить JSON (dict) по HTTPS без перенаправления секрета на другой сервер.

        Параметры
            url (str) — адрес GET, form (dict или None) — поля POST к token endpoint.
        Исключения
            OSError, HTTPException или ValueError при ошибке сети или ответа.
        """
        parts = endpoint(url)
        conn = HTTPSConnection(parts.hostname, parts.port, context=self.tls, timeout=8)
        path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        try:
            if form is None:
                conn.request("GET", path)
            else:
                conn.request("POST", path, urlencode(form), {
                    "Authorization": self.basic, "Content-Type": "application/x-www-form-urlencoded"})
            response = conn.getresponse()
            if response.status != 200:
                raise ValueError("OIDC request failed")
            data = response.read(1048577)
            if len(data) > 1048576:
                raise ValueError("Oversized OIDC response")
            return json.loads(data)
        finally:
            conn.close()

    def login(self, flow):
        """Вернуть URL входа (str) по параметрам попытки flow (dict)."""
        digest = hashlib.sha256(flow["verifier"].encode()).digest()
        params = urlencode(dict(client_id=self.client, response_type="code", scope=self.scope,
                                redirect_uri=self.callback, state=flow["state"], nonce=flow["nonce"],
                                code_challenge_method="S256",
                                code_challenge=base64.urlsafe_b64encode(digest).rstrip(b"=")))
        return self.authorize + ("&" if "?" in self.authorize else "?") + params

    def identify(self, code, flow):
        """Обменять код (str) для попытки flow (dict) и вернуть проверенные поля ID-токена (dict).

        При отказе возникают ValueError, PyJWTError, ошибки сети или разбора ответа.
        """
        token = self.fetch(self.token, dict(grant_type="authorization_code", code=code,
                                          redirect_uri=self.callback, code_verifier=flow["verifier"]))["id_token"]
        # Заголовок пока не проверен. Он может выбрать только ключ из JWKS нашего issuer.
        header = jwt.get_unverified_header(token)
        kid = header["kid"]
        if header["alg"] != "RS256" or not isinstance(kid, str) or not kid or "crit" in header:
            raise ValueError("Invalid ID token header")
        key, = [item for item in self.fetch(self.jwks)["keys"]
                if item.get("kid") == kid and item["kty"] == "RSA" and item.get("use", "sig") == "sig"
                and item.get("alg", "RS256") == "RS256" and "d" not in item]
        public = RSAAlgorithm.from_jwk(key)
        if public.key_size < 2048:
            raise ValueError("Invalid signing key")
        claims = jwt.decode(token, public, algorithms=["RS256"], issuer=self.issuer,
                            audience=self.client, options={"require": ["iss", "aud", "exp", "iat", "sub", "nonce"]})
        # Разрешаем только нашего клиента, включая вариант aud в виде массива.
        if (claims["aud"] not in (self.client, [self.client]) or claims.get("azp", self.client) != self.client
                or claims["iss"] != self.issuer or claims["nonce"] != flow["nonce"]
                or not SUBJECT.fullmatch(claims["sub"])):
            raise ValueError("Invalid ID token claims")
        return claims


class Sessions:
    """Файлы попыток входа и сессий одного последовательного процесса."""

    def __init__(self, settings, secure):
        """Проверить settings (SectionProxy) и настроить cookie по secure (bool).

        Неверные параметры вызывают ValueError."""
        self.cookie_name = "__Host-" + COOKIE if secure else COOKIE + "-http"
        self.cookie_security = "Secure; " if secure else ""
        self.root = Path(settings["state_dir"])
        self.ttl = settings.getint("session_seconds")
        info = self.root.stat()
        if (not self.root.is_absolute() or not self.root.is_dir() or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or not 1 <= self.ttl <= 3600):
            raise ValueError("Expected private state_dir and session_seconds in 1..3600")
        self.cleanup_at = 0

    def save(self, data, expires):
        """Записать data (dict) до expires (Unix-время) и вернуть заголовок cookie (tuple).

        При сбое записи возникает OSError.
        """
        token = secrets.token_urlsafe(32)
        path = self.root / hashlib.sha256(token.encode()).hexdigest()
        with path.open("x", encoding="utf-8") as file:
            json.dump(dict(data, expires=expires), file)
        return ("Set-Cookie", f"{self.cookie_name}={token}; Path=/; {self.cookie_security}HttpOnly; SameSite=Lax; "
                f"Max-Age={max(1, int(expires - time.time()))}")

    def read(self, environ, consume=False):
        """Прочитать сессию из WSGI environ (dict), при consume (bool) удалить попытку.

        Возвращает dict или пустой dict при отсутствии сессии. Ошибки диска дают OSError.
        """
        now = time.time()
        if now >= self.cleanup_at:
            # Ни одна сессия не живёт дольше часа. Срок проверяется и при каждом чтении.
            for path in self.root.iterdir():
                if re.fullmatch("[0-9a-f]{64}", path.name) and path.stat().st_mtime < now - 3600:
                    path.unlink()
            self.cleanup_at = now + 60
        cookie = SimpleCookie(environ.get("HTTP_COOKIE", "")).get(self.cookie_name)
        if not cookie or not re.fullmatch(r"[\w-]{43}", cookie.value, re.ASCII):
            return {}
        path = self.root / hashlib.sha256(cookie.value.encode()).hexdigest()
        try:
            with path.open(encoding="utf-8") as file:
                data = json.load(file)
                if data["expires"] <= now or consume and "state" in data:
                    # До обмена кода удаляем попытку. Повторный callback не пройдёт.
                    path.unlink()
                return data if data["expires"] > now else {}
        except FileNotFoundError:
            return {}


def create_app(config):
    """Создать WSGI-приложение (Callable) по config (ConfigParser).

    При неверных привязках возникает ValueError, при недоступности SSO — ошибка обнаружения.
    """
    render_page = partial(page, version=VERSION, footer_html=config["web"].get("footer_html", ""))
    origin = config["web"]["origin"]
    sessions = Sessions(config["sso"], secure=origin.startswith("https://"))
    provider = Provider(config["sso"], origin)
    accounts = config["subjects"]
    names = {subject: username.lower() for username, subject in accounts.items()}
    if not names or len(names) != len(accounts) or len(set(names.values())) != len(names) or any(
        not valid_username(username) or not SUBJECT.fullmatch(subject) or "," in subject
        for subject, username in names.items()
    ):
        raise ValueError("[subjects] expected distinct OIDC subjects mapped to valid Kubernetes usernames")

    def application(environ, start_response):
        """Обработать WSGI-запрос (dict, Callable) и вернуть list[bytes] со страницей или отказом."""
        path, method = environ["PATH_INFO"], environ["REQUEST_METHOD"]
        if path not in ("/", "/callback"):
            return render_page(start_response, HTTPStatus.NOT_FOUND, "<p>Страница не найдена.</p>")
        if method != "GET" and (path != "/" or method != "POST"):
            return render_page(start_response, HTTPStatus.METHOD_NOT_ALLOWED, "<p>Метод недоступен.</p>")
        if method == "POST" and environ.get("HTTP_ORIGIN") != origin:
            environ["kubeconfig.failure"] = "origin_mismatch"
            return render_page(start_response, HTTPStatus.FORBIDDEN, "<p>Запрос отклонён.</p>")

        try:
            data = sessions.read(environ, consume=path == "/callback")
            if path == "/callback":
                query = parse_qs(environ["QUERY_STRING"], keep_blank_values=True, max_num_fields=16)
                if ("error" in query or query.get("state") != [data["state"]]
                        or query.get("iss", [provider.issuer]) != [provider.issuer]):
                    raise ValueError("Invalid callback")
                code, = query["code"]
                if not code:
                    raise ValueError("Missing code")
                claims = provider.identify(code, data)
                if claims["sub"] not in names:
                    environ["kubeconfig.failure"] = "unmapped_sso_account"
                    return render_page(start_response, HTTPStatus.FORBIDDEN,
                                       "<p>Для вашей учётной записи не настроено имя Kubernetes.</p>")
                # Меняем идентификатор после входа. Токены на диск не записываем.
                expires = min(int(claims["exp"]), time.time() + sessions.ttl)
                session = dict(sub=claims["sub"], issuer=provider.issuer, client=provider.client)
                return render_page(start_response, HTTPStatus.SEE_OTHER, "",
                                   [("Location", "/"), sessions.save(session, expires)])

            username = names.get(data.get("sub"))
            if not username or data.get("issuer") != provider.issuer or data.get("client") != provider.client:
                if method == "POST":
                    raise ValueError("Missing session")
                flow = {name: secrets.token_urlsafe(32) for name in ("state", "nonce", "verifier")}
                return render_page(start_response, HTTPStatus.FOUND, "",
                                   [("Location", provider.login(flow)), sessions.save(flow, time.time() + 300)])
        except (OSError, HTTPException, jwt.PyJWTError, CookieError, ValueError, KeyError,
                TypeError, AttributeError, OverflowError) as exc:
            LOG.warning("SSO failed (%s)", type(exc).__name__)
            environ["kubeconfig.failure"] = "sso_failure"
            return render_page(start_response, HTTPStatus.UNAUTHORIZED,
                               '<p>Вход не подтверждён. <a href="/">Войти снова</a>.</p>')

        if method == "GET":
            return render_page(start_response, HTTPStatus.OK,
                               f"<p>Имя Kubernetes: <strong>{html.escape(username)}</strong></p>"
                               '<form method="post" action="/">'
                               '<button type="submit">Создать kubeconfig</button></form>')
        try:
            kubeconfig = issue_kubeconfig(config["kubernetes"], username)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            LOG.error("Certificate issuance failed (%s)", type(exc).__name__)
            return render_page(start_response, HTTPStatus.SERVICE_UNAVAILABLE,
                               '<p>Выпуск сертификата недоступен. <a href="/">Вернуться к форме</a>.</p>')

        environ["kubeconfig.issued_to"] = username.lower()
        return render_page(start_response, HTTPStatus.OK,
                           '<p><label>Скопируйте содержимое в файл kubeconfig.<br>'
                           f'<textarea rows="24" cols="76" readonly>{html.escape(kubeconfig)}</textarea>'
                           '</label></p><p><a href="/">Вернуться к форме</a></p>')

    log_startup("sso", VERSION)
    return audit_requests(application, "sso", config["kubernetes"].getint("certificate_days", fallback=365))


if __name__ == "__main__":
    config = load_config(preserve_key_case=True)
    serve_backend(config["backend"], create_app(config))
