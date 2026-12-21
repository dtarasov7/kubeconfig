import argparse
import configparser
import hashlib
import hmac
import html
import json
import logging
import os
import pwd
import re
import secrets
import sqlite3
import ssl
import string
import subprocess
import sys
import syslog
import time
from contextlib import closing
from datetime import datetime, timezone
from functools import partial
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs

import issuer_common
from issuer_common import audit_requests, issue_kubeconfig, kubeconfig_page, load_config, log_startup, page as render_page
from issuer_common import valid_username, validate_file, serve_backend


MAX_FORM_BYTES = 8192
AUTH_TIMEOUT_SECONDS = 30
VERSION = "v1.9.0"
FORM_COOKIE = "kubeconfig-form"
APPROVAL_ALPHABET = string.ascii_uppercase + string.digits
# Прежние коды остаются действительными до истечения их срока.
APPROVAL_CODE = re.compile(r"(?:[A-Z0-9]{4}-){2}[A-Z0-9]{4}|[A-Za-z0-9_-]{32}")
RETRY = '<p><a href="/">Открыть новую форму входа</a></p>'
LOG = logging.getLogger(__name__)
FORM = """
<form action="/" method="post" accept-charset="UTF-8">
  <p><label>Имя в Active Directory<br>
    <input name="username" autocomplete="username" maxlength="64" required>
  </label></p>
  <p><label>Пароль<br>
    <input name="password" type="password" autocomplete="current-password" required>
  </label></p>
  {form_token_field}
  {approval_field}
  <button type="submit">Создать kubeconfig</button>
</form>
"""


class CredentialsRejected(Exception):
    """AD отклонил bind пользователя с кодом 49."""


class AdmissionRejected(Exception):
    """Вход отклонён политикой группы, состояния AD или лимитом попыток."""


def reserve_attempt(settings, username):
    """Зарезервировать попытку для имени username (str) до передачи пароля в AD."""
    now = int(time.time())
    with closing(sqlite3.connect(settings["attempts_db"])) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS attempts "
                   "(name TEXT PRIMARY KEY, expires INTEGER NOT NULL, count INTEGER NOT NULL)")
        db.execute("DELETE FROM attempts WHERE expires <= ?", (now,))
        row = db.execute("SELECT count FROM attempts WHERE name = ?", (username,)).fetchone()
        if row and row[0] >= int(settings["max_attempts"]):
            raise AdmissionRejected("attempt_limit")
        db.execute("INSERT INTO attempts VALUES (?, ?, 1) "
                   "ON CONFLICT(name) DO UPDATE SET count = count + 1",
                   (username, now + int(settings["attempt_window_seconds"])))


def reset_attempts(settings, username):
    """Сбросить счётчик имени username (str) после успешного bind."""
    with closing(sqlite3.connect(settings["attempts_db"])) as db, db:
        db.execute("DELETE FROM attempts WHERE name = ?", (username,))


def token_settings(config):
    """Вернуть настройки административных токенов из ConfigParser."""
    section = config["token"] if config.has_section("token") else configparser.ConfigParser()["DEFAULT"]
    settings = {
        "enabled": section.getboolean("enabled", fallback=False),
        "database": section.get("database", "/var/lib/kubeconfig-issuer/tokens.sqlite3"),
        "lifetime_minutes": section.getint("lifetime_minutes", fallback=60),
        "max_failed_attempts": section.getint("max_failed_attempts", fallback=3),
    }
    if (not Path(settings["database"]).is_absolute() or settings["lifetime_minutes"] < 1
            or settings["max_failed_attempts"] < 1):
        raise ValueError("[token] invalid database, lifetime or attempt limit")
    return settings


def token_db(settings):
    """Открыть SQLite из settings (dict) и подготовить таблицу токенов."""
    db = sqlite3.connect(settings["database"])
    try:
        db.execute("""CREATE TABLE IF NOT EXISTS approval_tokens (
            digest TEXT PRIMARY KEY, username TEXT NOT NULL, creator TEXT NOT NULL,
            created INTEGER NOT NULL, expires INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'active', used INTEGER)""")
        db.execute("CREATE INDEX IF NOT EXISTS approval_username ON approval_tokens(username, status)")
    except sqlite3.Error:
        db.close()
        raise
    return db


def reserve_token(settings, username, code):
    """Зарезервировать попытку для токена code (str) и вернуть его хеш."""
    digest = hashlib.sha256(code.encode("ascii")).hexdigest()
    with closing(token_db(settings)) as db, db:
        cursor = db.execute("""UPDATE approval_tokens SET attempts = attempts + 1
            WHERE digest = ? AND username = ? AND status = 'active'
            AND expires > CAST(strftime('%s','now') AS INTEGER) AND attempts < ?
            """, (digest, username, settings["max_failed_attempts"]))
        if cursor.rowcount != 1:
            raise AdmissionRejected("approval_token_rejected")
    return digest


def consume_token(settings, username, digest):
    """Атомарно погасить подтверждённый токен до выдачи сертификата."""
    with closing(token_db(settings)) as db, db:
        cursor = db.execute("""UPDATE approval_tokens SET status = 'used', used = CAST(strftime('%s','now') AS INTEGER)
            WHERE digest = ? AND username = ? AND status = 'active' AND expires > CAST(strftime('%s','now') AS INTEGER)""",
                            (digest, username))
        if cursor.rowcount != 1:
            raise AdmissionRejected("approval_token_rejected")


def token_admin(arguments):
    """Выполнить административную команду из arguments (list[str])."""
    parser = argparse.ArgumentParser(description="Администрирование токенов выдачи kubeconfig")
    commands = parser.add_mutually_exclusive_group(required=True)
    commands.add_argument("--create-token", metavar="USERNAME")
    commands.add_argument("--revoke-token", metavar="USERNAME")
    commands.add_argument("--list-tokens", action="store_true")
    parser.add_argument("--ttl", type=int, metavar="MINUTES")
    args = parser.parse_args(arguments)
    target = args.create_token if args.create_token is not None else args.revoke_token
    if target is not None and not valid_username(target):
        parser.error("Недопустимое имя пользователя")
    if args.ttl is not None and (not args.create_token or args.ttl < 1):
        parser.error("--ttl требует --create-token и положительное число минут")

    settings = token_settings(load_config())
    if not settings["enabled"]:
        parser.error("Включите [token] enabled")
    now = int(time.time())
    actor = pwd.getpwuid(os.getuid()).pw_name
    creator = os.environ.get("SUDO_USER") or actor
    with closing(token_db(settings)) as db, db:
        if args.list_tokens:
            rows = db.execute("""SELECT username, creator, expires, attempts FROM approval_tokens
                WHERE status = 'active' AND expires > ? AND attempts < ? ORDER BY username""",
                              (now, settings["max_failed_attempts"])).fetchall()
            print(json.dumps([
                dict(username=name, creator=owner,
                     expires=datetime.fromtimestamp(expiry, timezone.utc).isoformat(), attempts=attempts)
                for name, owner, expiry, attempts in rows
            ], ensure_ascii=False))
            return
        username = target.lower()
        revoked = db.execute("UPDATE approval_tokens SET status = 'revoked' "
                             "WHERE username = ? AND status = 'active'", (username,)).rowcount
        if args.create_token:
            code = "-".join("".join(secrets.choice(APPROVAL_ALPHABET) for _ in range(4))
                            for _ in range(3))
            digest = hashlib.sha256(code.encode("ascii")).hexdigest()
            expires = now + (args.ttl or settings["lifetime_minutes"]) * 60
            expiry_label = datetime.fromtimestamp(expires, timezone.utc).isoformat()
            db.execute("INSERT INTO approval_tokens (digest,username,creator,created,expires) "
                       "VALUES (?,?,?,?,?)", (digest, username, creator, now, expires))
    event = dict(action="create" if args.create_token else "revoke", username=username,
                 creator=creator, run_as=actor, revoked=revoked, date=datetime.now(timezone.utc).isoformat())
    syslog.syslog(syslog.LOG_INFO, "kubeconfig_token_admin " + json.dumps(event, ensure_ascii=True))
    if args.create_token:
        print(f"Пользователь: {username}\nТокен: {code}\nДействует до: "
              f"{expiry_label}\nИспользований: 1")
    else:
        print(f"Отозвано токенов: {revoked}")


class DirectoryError(Exception):
    """Сбой LDAP с указанием этапа и результата операции."""

    def __init__(self, stage, result=None):
        """Сохранить этап stage (str) и результат result (dict или None)."""
        super().__init__(stage)
        self.stage = stage
        self.result = result or {}


def directory_failure(stage, exc):
    """Вернуть DirectoryError для исключения exc на этапе stage (str)."""
    return DirectoryError(stage, {"result": getattr(exc, "result", None),
                                  "description": getattr(exc, "description", None)})


def certificate_groups(settings, member_of):
    """Преобразовать значения LDAP memberOf в имена групп для сертификата."""
    from ldap3.utils.dn import parse_dn

    groups = []
    use_dn = settings.getboolean("group_use_dn", fallback=False)
    add_prefix = settings.getboolean("group_ad_prefix", fallback=False)
    remove_spaces = settings.getboolean("group_remove_spaces", fallback=False)
    for raw_dn in member_of:
        name = raw_dn.decode("utf-8")
        if not use_dn:
            for attribute, value, separator in parse_dn(name):
                if attribute.lower() == "cn":
                    # LDAP экранирует как отдельные символы, так и байты UTF-8.
                    name = re.sub(rb"\\([0-9a-fA-F]{2}|.)",
                                  lambda match: bytes.fromhex(match[1].decode("ascii"))
                                  if len(match[1]) == 2 else match[1],
                                  value.encode("utf-8")).decode("utf-8")
                    break
                if separator != "+":
                    raise ValueError("Group RDN has no CN")
        name = name.lower()
        if remove_spaces:
            name = name.replace(" ", "")
        if not name or "\0" in name:
            raise ValueError("Invalid group name")
        if add_prefix:
            name = "ad:" + name
        if name.startswith("system:"):
            raise ValueError("Reserved Kubernetes group")
        groups.append(name)
    return list(dict.fromkeys(groups))


def authenticate(ad, username, password):
    """Найти учётную запись в AD и проверить пароль через LDAP или LDAPS.

    Параметры
        ad (SectionProxy) — настройки сервера, ветки поиска и сервисной учётной записи.
        username (str) — введённое короткое имя AD.
        password (str) — введённый пароль пользователя.
    Возвращает
        Пара из имени sAMAccountName и списка групп или None при неоднозначном поиске.
    Исключения
        CredentialsRejected при отказе AD в пользовательском bind, DirectoryError при сбое LDAP.
    """
    from ldap3 import NONE, SIMPLE, SUBTREE, Connection, Server, Tls
    from ldap3.core.exceptions import LDAPException
    from ldap3.utils.conv import escape_filter_chars

    use_tls = ad.getboolean("tls", fallback=True)
    tls = None
    if use_tls:
        tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=ad["ca_cert"], sni=ad["host"],
                  ssl_options=[ssl.OP_NO_TLSv1, ssl.OP_NO_TLSv1_1])
    server = Server(ad["host"], port=ad.getint("port"), use_ssl=use_tls, tls=tls,
                    get_info=NONE, connect_timeout=5)
    options = dict(authentication=SIMPLE, auto_referrals=False, receive_timeout=5,
                   check_names=False)
    lookup = None
    stage = "Вход служебной учётной записи в AD"
    try:
        lookup = Connection(server, user=ad["bind_dn"], password=ad["bind_password"], **options)
        if not lookup.bind():
            raise DirectoryError(stage, lookup.result)
        stage = "Поиск учётной записи в AD"
        account_filter = f"(sAMAccountName={escape_filter_chars(username)})"
        group_filters = "".join(f"(memberOf={escape_filter_chars(dn)})"
                                for dn in ad.get("allowed_group_dns", "").splitlines() if dn.strip())
        membership_filter = f"(|{group_filters})" if group_filters else ""
        attributes = ["sAMAccountName", "userAccountControl", "msDS-User-Account-Control-Computed"]
        include_groups = ad.getboolean("include_groups", fallback=False)
        if include_groups:
            attributes.append("memberOf")
        lookup.search(ad["base_dn"],
                      f"(&(objectCategory=person)(objectClass=user){account_filter}{membership_filter})",
                      search_scope=SUBTREE,
                      attributes=attributes,
                      size_limit=2, time_limit=5)
        result = (lookup.result or {}).get("result")
        if result == 4:  # Число найденных записей превысило лимит поиска LDAP.
            return None
        if result != 0:
            raise DirectoryError(stage, lookup.result)
        entries = [item for item in lookup.response if item["type"] == "searchResEntry"]
        if len(entries) != 1:
            return None
        entry = entries[0]
        # Биты AD ACCOUNTDISABLE и LOCKOUT проверяются до пользовательского bind.
        attributes = {name.lower(): values for name, values in entry["raw_attributes"].items()}
        try:
            uac, = attributes["useraccountcontrol"]
            computed, = attributes["msds-user-account-control-computed"]
            blocked = int(uac) & 2 or int(computed) & 16
        except (KeyError, ValueError, TypeError):
            raise DirectoryError("Проверка состояния учётной записи в AD")
        if blocked:
            raise AdmissionRejected("disabled_or_locked_account")
        # Читаем исходное значение LDAP, чтобы не зависеть от форматирования ldap3.
        names = next((values for attr, values in entry["raw_attributes"].items()
                      if attr.lower() == "samaccountname"), [])
        if len(names) != 1 or not entry["dn"]:
            return None
        try:
            account_name = names[0].decode("utf-8")
        except UnicodeDecodeError:
            return None
        if not valid_username(account_name):
            return None
        try:
            groups = certificate_groups(ad, attributes.get("memberof", [])) if include_groups else []
        except (ValueError, LDAPException) as exc:
            raise DirectoryError("Чтение групп учётной записи в AD") from exc
    except (LDAPException, OSError) as exc:
        raise directory_failure(stage, exc) from exc
    finally:
        close_directory(lookup, stage)

    # Проверяем пароль именно для DN найденной записи.
    attempt_key = account_name.casefold()
    reserve_attempt(ad, attempt_key)
    login = None
    stage = "Проверка пароля пользователя в AD"
    try:
        login = Connection(server, user=entry["dn"], password=password, **options)
        if login.bind():
            reset_attempts(ad, attempt_key)
            return account_name, groups
        if (login.result or {}).get("result") == 49:  # AD отклонил пароль или вход для этой записи.
            raise CredentialsRejected()
        raise DirectoryError(stage, login.result)
    except (LDAPException, OSError) as exc:
        raise directory_failure(stage, exc) from exc
    finally:
        close_directory(login, stage)


def close_directory(connection, stage):
    """Закрыть connection (Connection или None), сохранив исходную ошибку этапа stage (str)."""
    from ldap3.core.exceptions import LDAPException

    if connection is not None:
        try:
            connection.unbind()
        except (LDAPException, OSError) as exc:
            LOG.warning("LDAP unbind failed stage=%r type=%s", stage, type(exc).__name__)


def report_directory_error(ad, exc, password):
    """Записать диагностику LDAP и вернуть безопасное сообщение для веб-формы.

    ad (SectionProxy) содержит адрес AD, exc (Exception) — ошибку,
    password (str) — пароль, который нужно исключить из журнала.
    """
    cause = exc.__cause__ or exc
    if not isinstance(exc, DirectoryError):
        exc = directory_failure("Настройка подключения к AD", exc)
    result = exc.result
    code = result.get("result")
    protocol = "LDAPS" if ad.getboolean("tls", fallback=True) else "LDAP без TLS"
    details = str(result.get("message") or (str(cause) if cause is not exc else ""))
    for secret in (ad["bind_password"], password):
        if secret:
            details = details.replace(secret, "[скрыто]")
    LOG.error("AD failure stage=%r transport=%r host=%r port=%s result=%r description=%r type=%s detail=%r",
              exc.stage, protocol, ad["host"], ad["port"], code, result.get("description"),
              type(cause).__name__, details[:1500])
    hints = {
        8: "Контроллер требует более защищённый способ входа. Проверьте политику LDAP signing и настройку LDAPS.",
        13: "Контроллер требует шифрование. Проверьте настройку LDAPS.",
        32: "Проверьте базу поиска [ad] base_dn.",
        49: "Контроллер отклонил вход служебной учётной записи. Проверьте её настройки и состояние.",
        50: "Проверьте права служебной учётной записи на поиск в каталоге.",
    }
    hint = hints.get(code, "Проверьте адрес, порт, режим TLS и доступность контроллера. Подробности в журнале сервиса.")
    status = f"Код LDAP {code}" if isinstance(code, int) else type(cause).__name__
    return f"{exc.stage} — ошибка ({protocol}, порт {ad['port']}, {status}). {hint}"


def parse_credentials(body, token, approval_required=False):
    """Извлечь имя и пароль из тела формы в дочернем процессе.

    Параметры
        body (bytes) — тело POST. token (str) — токен формы.
        approval_required (bool) — требуется административный токен.
    Возвращает
        tuple[str, str, str] с именем, паролем и административным токеном.
    Исключения
        ValueError при неверном размере, кодировке или составе полей.
    """
    if not 0 < len(body) <= MAX_FORM_BYTES:
        raise ValueError("Invalid body size")
    fields = parse_qs(body.decode("ascii"), keep_blank_values=True, strict_parsing=True,
                      max_num_fields=4, errors="strict")
    expected_fields = {"username", "password", "approval_token" if approval_required else "form_token"}
    if fields.keys() != expected_fields:
        raise ValueError("Invalid form fields")
    if not approval_required:
        submitted_token, = fields["form_token"]
        if not submitted_token.isascii() or not hmac.compare_digest(token, submitted_token):
            raise ValueError("Invalid browser form token")
    username, = fields["username"]
    password, = fields["password"]
    if not valid_username(username) or not password or "\0" in password:
        raise ValueError("Invalid credentials format")
    approval, = fields.get("approval_token", [""])
    return username, password, approval.strip()


def authentication_worker():
    """Проверить форму из stdin и записать в stdout результат без пароля.

    Возвращает код завершения int. При внутреннем сбое записывает только тип ошибки.
    """
    logging.basicConfig(level=logging.INFO)
    try:
        from ldap3.core.exceptions import LDAPException

        config = configparser.ConfigParser(interpolation=None)
        settings, token, approval_settings = json.loads(sys.stdin.buffer.readline())
        config["ad"] = settings
        ad = config["ad"]
        try:
            username, password, code = parse_credentials(
                sys.stdin.buffer.read(MAX_FORM_BYTES + 1), token, approval_settings["enabled"])
        except ValueError:
            result = {"status": "invalid_form"}
        else:
            try:
                digest = None
                if approval_settings["enabled"]:
                    if not APPROVAL_CODE.fullmatch(code):
                        raise AdmissionRejected("approval_token_rejected")
                    digest = reserve_token(approval_settings, username.lower(), code)
                confirmed = authenticate(ad, username, password)
                if digest is not None and confirmed is not None:
                    if confirmed[0].lower() != username.lower():
                        raise AdmissionRejected("approval_token_rejected")
                    consume_token(approval_settings, confirmed[0].lower(), digest)
            except AdmissionRejected as exc:
                result = {"status": str(exc), "username": username}
            except CredentialsRejected:
                result = {"status": "invalid_password_or_account_restricted", "username": username}
            except (DirectoryError, LDAPException, OSError) as exc:
                result = {"status": "ldap_error", "message": report_directory_error(ad, exc, password)}
            else:
                if confirmed is None:
                    result = {"status": "unknown_or_disallowed_account", "username": username}
                else:
                    account_name, groups = confirmed
                    result = {"status": "authenticated", "username": account_name, "groups": groups}
        print(json.dumps(result, ensure_ascii=True))
    except Exception as exc:
        LOG.error("AD authentication worker failed (%s)", type(exc).__name__)
        return 1
    return 0


def authenticate_in_worker(ad, environ, token, approval_settings):
    """Передать форму и настройки AD дочернему процессу через stdin.

    ad (SectionProxy) — настройки AD, environ (dict) — входной запрос WSGI, token (str) — токен формы.
    approval_settings (dict) — настройки административных токенов.
    Возвращает dict с результатом после завершения процесса. При сбое запуска,
    ожидания или протокола возникают OSError, SubprocessError или RuntimeError.
    """
    try:
        length = int(environ.get("CONTENT_LENGTH") or "0")
    except ValueError:
        return {"status": "invalid_form"}
    if not 0 < length <= MAX_FORM_BYTES:
        return {"status": "invalid_form"}

    entrypoint = str(Path(__file__).resolve())
    worker_env = os.environ.copy()
    module_dir = str(Path(issuer_common.__file__).resolve().parent)
    pythonpath = worker_env.get("PYTHONPATH")
    worker_env["PYTHONPATH"] = module_dir + (os.pathsep + pythonpath if pythonpath else "")
    # В основном процессе форма остаётся байтами. Ни форма, ни секреты INI не идут в argv.
    payload = bytearray(json.dumps([dict(ad), token, approval_settings], ensure_ascii=True), "ascii")
    payload.append(10)
    header_size = len(payload)
    try:
        payload.extend(environ["wsgi.input"].read(length))
        if len(payload) != header_size + length:
            return {"status": "invalid_form"}
        completed = subprocess.run(
            [sys.executable, "-B", entrypoint, "--authenticate"],
            input=payload, stdout=subprocess.PIPE, close_fds=True, env=worker_env,
            timeout=AUTH_TIMEOUT_SECONDS, check=True,
        )
    finally:
        # Затираем наш буфер, но не управляем внутренними буферами WSGI, TLS и ОС.
        payload[:] = b"\x00" * len(payload)

    try:
        result = json.loads(completed.stdout)
        status = result.get("status")
        if status == "invalid_form":
            return result
        if status in ("authenticated", "invalid_password_or_account_restricted", "unknown_or_disallowed_account",
                      "disabled_or_locked_account", "attempt_limit", "approval_token_rejected"):
            username = result.get("username")
            if status == "authenticated":
                groups = result.get("groups")
                if not isinstance(groups, list) or not all(isinstance(group, str) for group in groups):
                    raise ValueError("Invalid AD worker groups")
            if isinstance(username, str) and valid_username(username):
                return result
        if status == "ldap_error" and isinstance(result.get("message"), str):
            return result
    except (ValueError, AttributeError):
        pass
    raise RuntimeError("Invalid AD worker response")


def create_app(config=None):
    """Инициализировать WSGI-приложение для входа по паролю AD.

    Параметры
        config (ConfigParser | None) — загруженная конфигурация или None для чтения INI.
    Возвращает
        Callable — обработчик запросов WSGI.
    Исключения
        Ошибки чтения или проверки конфигурации.
    """
    if config is None:
        config = load_config()
    ad = config["ad"]
    if not 1 <= ad.getint("port") <= 65535:
        raise ValueError("[ad] invalid port")
    for name in ("host", "base_dn", "bind_dn", "bind_password"):
        if not ad[name]:
            raise ValueError(f"[ad] {name} is required")
    if ad.getboolean("tls", fallback=True):
        validate_file(ad, "ca_cert")

    from ldap3.utils.dn import parse_dn

    groups = [line.strip() for line in ad.get("allowed_group_dns", "").splitlines() if line.strip()]
    for group in groups:
        if len(parse_dn(group)) < 2:
            raise ValueError("[ad] expected a full group DN")
    ad["allowed_group_dns"] = "\n".join(groups)
    for option in ("include_groups", "group_ad_prefix", "group_use_dn", "group_remove_spaces"):
        ad.getboolean(option, fallback=False)
    ad.setdefault("attempts_db", "/var/lib/kubeconfig-issuer/attempts.sqlite3")
    ad.setdefault("max_attempts", "3")
    ad.setdefault("attempt_window_seconds", "900")
    if (not Path(ad["attempts_db"]).is_absolute() or ad.getint("max_attempts") < 1
            or ad.getint("attempt_window_seconds") < 1):
        raise ValueError("[ad] invalid attempt limiter settings")

    approval_settings = token_settings(config)
    approval_required = approval_settings["enabled"]
    approval_field = (
        '<p><label>Одноразовый токен администратора<br>'
        '<input name="approval_token" autocomplete="off" maxlength="32" required></label></p>'
        if approval_required else ""
    )
    forms = {}
    page = partial(render_page, version=VERSION, footer_html=config["web"].get("footer_html", ""))

    certificate_days = config["kubernetes"].getint("certificate_days", fallback=365)

    def application(environ, start_response):
        """Показать форму или выдать kubeconfig после LDAPS-аутентификации.

        Параметры
            environ (dict) — окружение WSGI с данными HTTP-запроса.
            start_response (Callable) — функция WSGI для отправки статуса и заголовков.
        Возвращает
            list[bytes] со страницей формы, результатом выдачи или сообщением об ошибке.
        """
        if environ["PATH_INFO"] != "/":
            return page(start_response, HTTPStatus.NOT_FOUND, "<p>Страница не найдена.</p>")
        if environ["REQUEST_METHOD"] == "GET":
            if approval_required:
                return page(start_response, HTTPStatus.OK,
                            FORM.format(form_token_field="", approval_field=approval_field))
            now = time.monotonic()
            while forms and next(iter(forms.values())) <= now:
                forms.pop(next(iter(forms)))
            if len(forms) >= 1024:
                forms.pop(next(iter(forms)))
            token = secrets.token_urlsafe(32)
            forms[token] = now + 300
            secure = "; Secure" if config["web"]["origin"].startswith("https://") else ""
            cookie = f"{FORM_COOKIE}={token}; Path=/; Max-Age=300; HttpOnly; SameSite=Strict{secure}"
            form_token_field = f'<input type="hidden" name="form_token" value="{token}">'
            return page(start_response, HTTPStatus.OK,
                        FORM.format(form_token_field=form_token_field, approval_field=""),
                        [("Set-Cookie", cookie)])
        if environ["REQUEST_METHOD"] != "POST":
            return page(start_response, HTTPStatus.METHOD_NOT_ALLOWED,
                        "<p>Метод недоступен.</p>", [("Allow", "GET, POST")])
        origin = environ.get("HTTP_ORIGIN")
        expected = config["web"]["origin"]
        if not approval_required and origin != expected:
            environ["kubeconfig.failure"] = "origin_mismatch"
            received = origin[:512] if origin else "заголовок отсутствует"
            LOG.warning("Origin rejected expected=%r received=%r", expected, received)
            reason = ("Браузер прислал Origin, который отличается от настройки [web] origin."
                      if origin else "В запросе отсутствует заголовок Origin.")
            return page(start_response, HTTPStatus.FORBIDDEN,
                        f"<p>{reason}</p><p>Получено <code>{html.escape(received)}</code>. "
                        f"Ожидается <code>{html.escape(expected)}</code>.</p>"
                        '<p>Откройте форму по настроенному адресу. Если адрес совпадает, '
                        'проверьте передачу заголовка Origin через nginx.</p>')
        if environ.get("CONTENT_TYPE", "").split(";", 1)[0] != "application/x-www-form-urlencoded":
            environ["kubeconfig.failure"] = "invalid_content_type"
            return page(start_response, HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "<p>Откройте форму входа.</p>")

        token = ""
        if not approval_required:
            try:
                cookie = SimpleCookie(environ.get("HTTP_COOKIE", "")).get(FORM_COOKIE)
            except CookieError:
                cookie = None
            token = cookie.value if cookie else ""
            if (environ.get("HTTP_SEC_FETCH_SITE") != "same-origin"
                    or environ.get("HTTP_SEC_FETCH_MODE") != "navigate"
                    or environ.get("HTTP_SEC_FETCH_DEST") != "document"
                    or forms.pop(token, 0) <= time.monotonic()):
                environ["kubeconfig.failure"] = "browser_form_required"
                return page(start_response, HTTPStatus.FORBIDDEN,
                            "<p>Отправьте новую форму входа из браузера.</p>" + RETRY)

        try:
            auth = authenticate_in_worker(ad, environ, token, approval_settings)
        except subprocess.TimeoutExpired:
            LOG.error("AD authentication worker exceeded %s seconds", AUTH_TIMEOUT_SECONDS)
            environ["kubeconfig.failure"] = "authentication_timeout"
            return page(start_response, HTTPStatus.SERVICE_UNAVAILABLE,
                        "<p>Превышено время ожидания проверки Active Directory.</p>" + RETRY)
        except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
            LOG.error("AD authentication worker request failed (%s)", type(exc).__name__)
            environ["kubeconfig.failure"] = "authentication_worker_error"
            return page(start_response, HTTPStatus.SERVICE_UNAVAILABLE,
                        "<p>Не удалось выполнить проверку Active Directory.</p>" + RETRY)

        status = auth["status"]
        if status == "invalid_form":
            environ["kubeconfig.failure"] = "invalid_form"
            return page(start_response, HTTPStatus.BAD_REQUEST, "<p>Проверьте имя и пароль.</p>" + RETRY)
        if status == "approval_token_rejected":
            environ["kubeconfig.failure"] = status
            environ["kubeconfig.attempted_username"] = auth["username"]
            return page(start_response, HTTPStatus.FORBIDDEN,
                        "<p>Одноразовый токен недействителен или исчерпал лимит попыток.</p>" + RETRY)
        if status == "attempt_limit":
            environ["kubeconfig.failure"] = status
            environ["kubeconfig.attempted_username"] = auth["username"]
            return page(start_response, HTTPStatus.TOO_MANY_REQUESTS,
                        "<p>Слишком много попыток. Повторите вход позже.</p>" + RETRY)
        if status in ("invalid_password_or_account_restricted", "unknown_or_disallowed_account",
                      "disabled_or_locked_account"):
            environ["kubeconfig.failure"] = status
            environ["kubeconfig.attempted_username"] = auth["username"]
            return page(start_response, HTTPStatus.FORBIDDEN, "<p>Имя или пароль не подтверждены.</p>" + RETRY)
        if status == "ldap_error":
            environ["kubeconfig.failure"] = "ldap_error"
            message = auth["message"]
            return page(start_response, HTTPStatus.SERVICE_UNAVAILABLE, f"<p>{html.escape(message)}</p>" + RETRY)

        username = auth["username"]
        try:
            kubeconfig = issue_kubeconfig(config["kubernetes"], username, groups=auth["groups"])
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            LOG.error("Certificate issuance failed (%s)", type(exc).__name__)
            return page(start_response, HTTPStatus.SERVICE_UNAVAILABLE, "<p>Выпуск сертификата недоступен.</p>" + RETRY)

        environ["kubeconfig.issued_to"] = username.lower()
        return kubeconfig_page(page, start_response, kubeconfig, certificate_days)

    log_startup("userpass", VERSION)
    return audit_requests(application, "userpass", certificate_days)


if __name__ == "__main__":
    if sys.argv[1:] == ["--authenticate"]:
        sys.exit(authentication_worker())
    if sys.argv[1:]:
        os.umask(0o077)
        try:
            token_admin(sys.argv[1:])
        except (ValueError, KeyError, OSError, OverflowError, sqlite3.Error) as exc:
            sys.exit(f"Ошибка административной команды ({type(exc).__name__})")
        sys.exit(0)
    config = load_config()
    serve_backend(config["backend"], create_app(config))
