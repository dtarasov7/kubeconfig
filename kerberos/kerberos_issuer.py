import base64
import binascii
import hashlib
import html
import logging
import re
import secrets
import sqlite3
import subprocess
import time
from contextlib import closing
from functools import partial
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import gssapi

from issuer_common import audit_requests, issue_kubeconfig, load_config, log_startup, page as render_page
from issuer_common import valid_username


LOG = logging.getLogger(__name__)
VERSION = "v1.4.0"
COOKIE_NAME = "kubeconfig-request"
TOKEN_ALPHABET = re.compile(r"[A-Za-z0-9_-]+")
HOST_AND_PORT = re.compile(r"[a-z0-9.-]+(?::[0-9]+)?")


def valid_token(value, length):
    """Проверить длину и алфавит значения из обмена.

    Параметры
        value (str) — идентификатор запроса, значение cookie или одноразовый код.
        length (int) — ожидаемая длина.
    Возвращает
        bool — значение имеет заданную длину и использует алфавит Base64 URL-safe.
    """
    return len(value) == length and TOKEN_ALPHABET.fullmatch(value) is not None


def digest(value):
    """Вычислить хеш значения для хранения в SQLite.

    Параметры
        value (str) — значение в ASCII.
    Возвращает
        bytes — бинарный хеш SHA-256.
    Исключения
        UnicodeEncodeError при наличии символов вне ASCII.
    """
    return hashlib.sha256(value.encode("ascii")).digest()


class Exchanges:
    """Хранит состояние обмена между терминалом и браузером в общей базе SQLite."""

    def __init__(self, path, request_seconds, code_seconds):
        """Открыть базу и при необходимости создать таблицу обменов.

        Параметры
            path (Path) — путь к SQLite в существующем каталоге.
            request_seconds (int) — срок жизни запроса в секундах.
            code_seconds (int) — максимальный срок жизни кода в секундах.
        Исключения
            sqlite3.Error при сбое открытия или инициализации базы.
        """
        self.path = path
        self.request_seconds = request_seconds
        self.code_seconds = code_seconds
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS exchanges (
                    browser BLOB PRIMARY KEY, request BLOB UNIQUE NOT NULL,
                    expires INTEGER NOT NULL, code BLOB, code_expires INTEGER, username TEXT
                )
            """)

    def start(self):
        """Создать запрос выдачи и удалить просроченные запросы.

        Возвращает
            tuple[str, str] со значением cookie и идентификатором для команды curl.
        Исключения
            sqlite3.Error при сбое записи в базу.
        """
        browser = secrets.token_urlsafe(32)
        request = secrets.token_urlsafe(18)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = int(time.time())
            db.execute("DELETE FROM exchanges WHERE expires <= ?", (now,))
            db.execute("INSERT INTO exchanges (browser, request, expires) VALUES (?, ?, ?)",
                       (digest(browser), digest(request), now + self.request_seconds))
        return browser, request

    def confirm(self, request, username):
        """Выдать одноразовый код для подтверждённого имени.

        Параметры
            request (str) — идентификатор, переданный из терминала.
            username (str) — имя Kubernetes, сопоставленное с Kerberos principal.
        Возвращает
            str с кодом или None, если запрос отсутствует, истёк или уже подтверждён.
        Исключения
            sqlite3.Error при сбое обновления записи.
        """
        code = secrets.token_urlsafe(18)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = int(time.time())
            # Условное обновление выдаёт один код даже при параллельных запросах.
            updated = db.execute("""
                UPDATE exchanges SET code = ?, code_expires = min(expires, ?), username = ?
                WHERE request = ? AND expires > ? AND code IS NULL
            """, (digest(code), now + self.code_seconds, username, digest(request), now))
            if updated.rowcount == 1:
                return code
        return None

    def redeem(self, browser, code):
        """Проверить код и атомарно погасить запрос выдачи.

        Параметры
            browser (str) — значение cookie исходной формы.
            code (str) — код, введённый в браузере.
        Возвращает
            str с подтверждённым именем Kubernetes или None при недействительном коде.
        Исключения
            sqlite3.Error при сбое чтения или удаления записи.
        """
        browser_hash = digest(browser)
        with closing(sqlite3.connect(self.path)) as db, db:
            # Блокируем запись до чтения, чтобы два процесса не погасили один код.
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""
                SELECT username FROM exchanges
                WHERE browser = ? AND code = ? AND code_expires > ?
            """, (browser_hash, digest(code), int(time.time()))).fetchone()
            if row is not None:
                db.execute("DELETE FROM exchanges WHERE browser = ?", (browser_hash,))
                return row[0]
        return None


def field(environ, name):
    """Прочитать единственное поле из тела формы.

    Параметры
        environ (dict) — окружение WSGI с типом, длиной и потоком тела запроса.
        name (str) — ожидаемое имя поля, request или code.
    Возвращает
        str — значение из 24 символов в алфавите Base64 URL-safe.
    Исключения
        ValueError при неверном типе, размере, кодировке или составе данных.
    """
    if environ.get("CONTENT_TYPE", "").split(";", 1)[0].lower() != "application/x-www-form-urlencoded":
        raise ValueError("Invalid content type")
    length = int(environ.get("CONTENT_LENGTH") or "0")
    if not 0 < length <= 1024:
        raise ValueError("Invalid request length")
    body = environ["wsgi.input"].read(length)
    if len(body) != length:
        raise ValueError("Incomplete request")
    parsed = parse_qs(body.decode("ascii"), strict_parsing=True, errors="strict", max_num_fields=1)
    if parsed.keys() != {name}:
        raise ValueError("Missing field")
    value, = parsed[name]
    if not valid_token(value, 24):
        raise ValueError("Invalid value")
    return value


def text_response(start_response, status, message, extra_headers=()):
    """Сформировать текстовый ответ WSGI для терминала.

    Параметры
        start_response (Callable) — функция WSGI для отправки статуса и заголовков.
        status (HTTPStatus) — статус ответа.
        message (str) — одноразовый код или сообщение об ошибке.
        extra_headers (Iterable[tuple[str, str]]) — дополнительные заголовки.
    Возвращает
        list[bytes] со строкой UTF-8, завершённой переводом строки.
    """
    data = (message + "\n").encode("utf-8")
    start_response(f"{status.value} {status.phrase}", [
        ("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(data))),
        ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
        *extra_headers,
    ])
    return [data]


def principal_in_realm(principal, realm):
    """Проверить форму Kerberos principal и точное совпадение realm.

    Параметры
        principal (str) — имя в форме пользователь@REALM.
        realm (str) — допустимый realm из конфигурации.
    Возвращает
        bool — имя имеет один компонент пользователя и принадлежит заданному realm.
    """
    account, separator, actual_realm = principal.partition("@")
    return bool(separator and account and actual_realm == realm and all(c.isprintable() for c in account)
                and "/" not in account and "\\" not in account)


def accept_kerberos(authorization, credentials):
    """Проверить данные HTTP Negotiate и извлечь имя клиента из контекста GSSAPI.

    Параметры
        authorization (str) — значение заголовка Authorization.
        credentials (gssapi.Credentials) — учётные данные HTTP-сервиса из keytab.
    Возвращает
        tuple[str | None, str | None] с именем клиента и значением WWW-Authenticate.
        При неверных данных, незавершённом обмене или другом механизме возвращает
        (None, "Negotiate").
    """
    scheme, _, encoded = authorization.partition(" ")
    if scheme.lower() != "negotiate" or not 0 < len(encoded) <= 32768:
        return None, "Negotiate"
    try:
        token = base64.b64decode(encoded, validate=True)
        accepted = gssapi.raw.accept_sec_context(token, acceptor_creds=credentials)
        # Имя клиента доступно для выдачи только после завершения обмена Kerberos.
        if accepted.more_steps or accepted.mech != gssapi.MechType.kerberos:
            return None, "Negotiate"
        principal = gssapi.raw.display_name(accepted.initiator_name).name.decode("utf-8")
    except (binascii.Error, UnicodeError, gssapi.exceptions.GSSError) as exc:
        LOG.info("Kerberos authentication rejected (%s)", type(exc).__name__)
        return None, "Negotiate"
    reply = "Negotiate " + base64.b64encode(accepted.token).decode("ascii") if accepted.token else None
    return principal, reply


def create_app():
    """Инициализировать WSGI-приложение с keytab и хранилищем обменов.

    Возвращает
        Callable — обработчик запросов WSGI.
    Исключения
        ValueError при неверных настройках, OSError при сбое работы с файлами,
        GSSError при инициализации GSSAPI, sqlite3.Error при сбое открытия базы.
    """
    # Ключи сопоставления Kerberos должны сохранять регистр имени principal.
    config = load_config(preserve_key_case=True)
    kerberos = config["kerberos"]
    realm = kerberos["realm"]
    origin = config["web"]["origin"]
    secure = origin.startswith("https://")
    cookie_name = "__Host-" + COOKIE_NAME if secure else COOKIE_NAME + "-http"
    cookie_security = "Secure; " if secure else ""
    token_url = origin + "/token"
    url = urlsplit(token_url)
    if (not HOST_AND_PORT.fullmatch(url.netloc) or not url.hostname
            or url.port == 0 or token_url != f"{url.scheme}://{url.netloc}/token"):
        raise ValueError("[web] origin must be http(s)://host[:port]")
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9.-]*", realm):
        raise ValueError("[kerberos] invalid AD realm")
    request_seconds = kerberos.getint("request_seconds")
    code_seconds = kerberos.getint("code_seconds")
    if not 10 <= code_seconds <= request_seconds <= 900:
        raise ValueError("Expected 10 <= code_seconds <= request_seconds <= 900")
    mappings = dict(config["principals"]) if "principals" in config else {}
    if (any(not principal_in_realm(principal, realm) or not valid_username(user) or "@" in user
            for principal, user in mappings.items()) or len({user.lower() for user in mappings.values()}) != len(mappings)):
        raise ValueError("[principals] expected distinct local usernames mapped from the configured realm")

    keytab = Path(kerberos["keytab"])
    if not keytab.is_absolute() or not keytab.is_file():
        raise ValueError("[kerberos] keytab must be an absolute file path")
    service = gssapi.Name(f"HTTP/{url.hostname}@{realm}", name_type=gssapi.NameType.kerberos_principal)
    credentials = gssapi.Credentials(name=service, usage="accept", store={"keytab": str(keytab)})
    gssapi.raw.set_neg_mechs(credentials, [gssapi.MechType.kerberos])

    database = Path(kerberos["database"])
    if not database.is_absolute():
        raise ValueError("[kerberos] database must be an absolute path")
    database.parent.mkdir(mode=0o700, exist_ok=True)
    exchanges = Exchanges(database, request_seconds, code_seconds)

    page = partial(render_page, version=VERSION, footer_html=config["web"].get("footer_html", ""))

    def application(environ, start_response):
        """Обслужить обмен билета на код или выдачу kubeconfig в браузере.

        Параметры
            environ (dict) — окружение WSGI с данными HTTP-запроса.
            start_response (Callable) — функция WSGI для отправки статуса и заголовков.
        Возвращает
            list[bytes] с текстовым ответом терминалу или HTML-страницей браузеру.
        """
        path = environ["PATH_INFO"]
        method = environ["REQUEST_METHOD"]
        try:
            if path == "/token":
                if method != "POST":
                    return text_response(start_response, HTTPStatus.METHOD_NOT_ALLOWED, "Use POST.",
                                         [("Allow", "POST")])
                if environ.get("HTTP_ORIGIN"):
                    environ["kubeconfig.failure"] = "browser_token_request"
                    return text_response(start_response, HTTPStatus.FORBIDDEN, "Use the terminal command.")
                principal, reply = accept_kerberos(environ.get("HTTP_AUTHORIZATION", ""), credentials)
                auth_headers = [("WWW-Authenticate", reply)] if reply else []
                if principal is None:
                    environ["kubeconfig.failure"] = "kerberos_authentication_failed"
                    return text_response(start_response, HTTPStatus.UNAUTHORIZED,
                                         "Kerberos authentication required.", auth_headers)
                username = mappings.get(principal, principal).lower()
                if not principal_in_realm(principal, realm) or not valid_username(username):
                    environ["kubeconfig.failure"] = "kerberos_identity_rejected"
                    return text_response(start_response, HTTPStatus.FORBIDDEN,
                                         "Kerberos identity not permitted.", auth_headers)
                try:
                    request = field(environ, "request")
                except ValueError:
                    environ["kubeconfig.failure"] = "invalid_request_id"
                    return text_response(start_response, HTTPStatus.BAD_REQUEST,
                                         "Invalid request identifier.", auth_headers)
                code = exchanges.confirm(request, username)
                if code is None:
                    environ["kubeconfig.failure"] = "invalid_or_expired_request"
                    return text_response(start_response, HTTPStatus.CONFLICT,
                                         "Open a new browser request.", auth_headers)
                return text_response(start_response, HTTPStatus.OK, code, auth_headers)

            if path != "/":
                return page(start_response, HTTPStatus.NOT_FOUND, "<p>Страница не найдена.</p>")
            if method == "GET":
                browser, request = exchanges.start()
                command = f"curl --negotiate -u : --fail --data 'request={request}' '{token_url}'"
                content = (
                    '<p>Получите Kerberos-билет на компьютере и выполните команду в терминале. '
                    'В PowerShell используйте <code>curl.exe</code>.</p>'
                    f'<pre>{html.escape(command)}</pre>'
                    '<form method="post" action="/"><p><label>Одноразовый код<br>'
                    '<input name="code" required minlength="24" maxlength="24" '
                    'autocomplete="off" spellcheck="false" autocapitalize="none"></label></p>'
                    '<button type="submit">Создать kubeconfig</button></form>'
                )
                cookie = (f"{cookie_name}={browser}; Path=/; Max-Age={request_seconds}; "
                          f"{cookie_security}HttpOnly; SameSite=Strict")
                return page(start_response, HTTPStatus.OK, content, [("Set-Cookie", cookie)])
            if method != "POST":
                return page(start_response, HTTPStatus.METHOD_NOT_ALLOWED,
                            "<p>Метод недоступен.</p>", [("Allow", "GET, POST")])
            if environ.get("HTTP_ORIGIN") != origin:
                environ["kubeconfig.failure"] = "origin_mismatch"
                return page(start_response, HTTPStatus.FORBIDDEN, "<p>Запрос отклонён.</p>")

            try:
                code = field(environ, "code")
                cookies = SimpleCookie(environ.get("HTTP_COOKIE", ""))
                browser = cookies[cookie_name].value
            except (ValueError, KeyError, CookieError):
                browser = ""
            if not valid_token(browser, 43):
                environ["kubeconfig.failure"] = "missing_or_invalid_browser_cookie"
                return page(start_response, HTTPStatus.BAD_REQUEST,
                            '<p>Откройте <a href="/">новую форму</a>.</p>')
            username = exchanges.redeem(browser, code)
            if username is None:
                environ["kubeconfig.failure"] = "invalid_or_expired_code"
                return page(start_response, HTTPStatus.FORBIDDEN,
                            '<p>Код недействителен. Вернитесь к форме или <a href="/">начните заново</a>.</p>')

            # Код уже погашен. При сбое OpenSSL понадобится новый запрос.
            kubeconfig = issue_kubeconfig(config["kubernetes"], username)
            environ["kubeconfig.issued_to"] = username.lower()
            return page(start_response, HTTPStatus.OK,
                        '<p><label>Скопируйте содержимое в файл kubeconfig.<br>'
                        f'<textarea rows="24" cols="76" readonly>{html.escape(kubeconfig)}</textarea>'
                        '</label></p><p><a href="/">Вернуться к форме</a></p>')
        except (sqlite3.Error, OSError, subprocess.SubprocessError) as exc:
            LOG.error("Kerberos kubeconfig request failed (%s)", type(exc).__name__)
            if path == "/token":
                return text_response(start_response, HTTPStatus.SERVICE_UNAVAILABLE, "Service unavailable.")
            return page(start_response, HTTPStatus.SERVICE_UNAVAILABLE,
                        '<p>Сервис недоступен. <a href="/">Начните заново</a> позже.</p>')

    log_startup("kerberos", VERSION)
    return audit_requests(application, "kerberos", config["kubernetes"].getint("certificate_days", fallback=365))
