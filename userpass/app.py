import configparser
import html
import json
import logging
import ssl
import subprocess
import sys
from functools import partial
from http import HTTPStatus
from pathlib import Path
from urllib.parse import parse_qs

from issuer_common import audit_requests, issue_kubeconfig, kubeconfig_page, load_config, log_startup, page as render_page
from issuer_common import valid_username, validate_file, serve_backend


MAX_FORM_BYTES = 8192
AUTH_TIMEOUT_SECONDS = 30
VERSION = "v1.5.0"
LOG = logging.getLogger(__name__)
FORM = """
<form action="/" method="post" accept-charset="UTF-8">
  <p><label>Имя в Active Directory<br>
    <input name="username" autocomplete="username" maxlength="64" required>
  </label></p>
  <p><label>Пароль<br>
    <input name="password" type="password" autocomplete="current-password" required>
  </label></p>
  <button type="submit">Создать kubeconfig</button>
</form>
"""


class CredentialsRejected(Exception):
    """AD отклонил bind пользователя с кодом 49."""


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


def authenticate(ad, username, password):
    """Найти учётную запись в AD и проверить пароль через LDAP или LDAPS.

    Параметры
        ad (SectionProxy) — настройки сервера, ветки поиска и сервисной учётной записи.
        username (str) — введённое короткое имя AD.
        password (str) — введённый пароль пользователя.
    Возвращает
        str с именем sAMAccountName из AD или None, если поиск не дал однозначного результата.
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
        lookup.search(ad["base_dn"], f"(&(objectCategory=person)(objectClass=user){account_filter})",
                      search_scope=SUBTREE, attributes=["sAMAccountName"],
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
    except (LDAPException, OSError) as exc:
        raise directory_failure(stage, exc) from exc
    finally:
        close_directory(lookup, stage)

    # Проверяем пароль именно для DN найденной записи.
    login = None
    stage = "Проверка пароля пользователя в AD"
    try:
        login = Connection(server, user=entry["dn"], password=password, **options)
        if login.bind():
            return account_name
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


def parse_credentials(body):
    """Извлечь имя и пароль из тела формы в дочернем процессе.

    Параметры
        body (bytes) — тело POST в формате application/x-www-form-urlencoded.
    Возвращает
        tuple[str, str] с именем пользователя и паролем.
    Исключения
        ValueError при неверном размере, кодировке или составе полей.
    """
    if not 0 < len(body) <= MAX_FORM_BYTES:
        raise ValueError("Invalid body size")
    fields = parse_qs(body.decode("ascii"), keep_blank_values=True, strict_parsing=True,
                      max_num_fields=2, errors="strict")
    if fields.keys() != {"username", "password"}:
        raise ValueError("Invalid form fields")
    username, = fields["username"]
    password, = fields["password"]
    if not valid_username(username) or not password or "\0" in password:
        raise ValueError("Invalid credentials format")
    return username, password


def authentication_worker():
    """Проверить форму из stdin и записать в stdout результат без пароля.

    Возвращает код завершения int. При внутреннем сбое записывает только тип ошибки.
    """
    logging.basicConfig(level=logging.INFO)
    try:
        from ldap3.core.exceptions import LDAPException

        config = configparser.ConfigParser(interpolation=None)
        config["ad"] = json.loads(sys.stdin.buffer.readline())
        ad = config["ad"]
        try:
            username, password = parse_credentials(sys.stdin.buffer.read(MAX_FORM_BYTES + 1))
        except ValueError:
            result = {"status": "invalid_form"}
        else:
            try:
                confirmed = authenticate(ad, username, password)
            except CredentialsRejected:
                result = {"status": "invalid_password_or_account_restricted", "username": username}
            except (DirectoryError, LDAPException, OSError) as exc:
                result = {"status": "ldap_error", "message": report_directory_error(ad, exc, password)}
            else:
                if confirmed is None:
                    result = {"status": "unknown_or_unusable_account", "username": username}
                else:
                    result = {"status": "authenticated", "username": confirmed}
        print(json.dumps(result, ensure_ascii=True))
    except Exception as exc:
        LOG.error("AD authentication worker failed (%s)", type(exc).__name__)
        return 1
    return 0


def authenticate_in_worker(ad, environ):
    """Передать форму и настройки AD дочернему процессу через stdin.

    ad (SectionProxy) — настройки AD, environ (dict) — входной запрос WSGI.
    Возвращает dict с результатом после завершения процесса. При сбое запуска,
    ожидания или протокола возникают OSError, SubprocessError или RuntimeError.
    """
    try:
        length = int(environ.get("CONTENT_LENGTH") or "0")
    except ValueError:
        return {"status": "invalid_form"}
    if not 0 < length <= MAX_FORM_BYTES:
        return {"status": "invalid_form"}

    # Поддерживаем запуск установленного app.py и python -m userpass.app из проекта.
    entrypoint = ["-m", f"{__package__}.app"] if __package__ else [str(Path(__file__).resolve())]
    # В основном процессе форма остаётся байтами. Ни форма, ни секреты INI не идут в argv.
    payload = bytearray(json.dumps(dict(ad), ensure_ascii=True), "ascii")
    payload.append(10)
    header_size = len(payload)
    try:
        payload.extend(environ["wsgi.input"].read(length))
        if len(payload) != header_size + length:
            return {"status": "invalid_form"}
        completed = subprocess.run(
            [sys.executable, "-B", *entrypoint, "--authenticate"],
            input=payload, stdout=subprocess.PIPE, close_fds=True,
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
        if status in ("authenticated", "invalid_password_or_account_restricted", "unknown_or_unusable_account"):
            username = result.get("username")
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
            return page(start_response, HTTPStatus.OK, FORM)
        if environ["REQUEST_METHOD"] != "POST":
            return page(start_response, HTTPStatus.METHOD_NOT_ALLOWED,
                        "<p>Метод недоступен.</p>", [("Allow", "GET, POST")])
        origin = environ.get("HTTP_ORIGIN")
        expected = config["web"]["origin"]
        if origin != expected:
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

        try:
            auth = authenticate_in_worker(ad, environ)
        except subprocess.TimeoutExpired:
            LOG.error("AD authentication worker exceeded %s seconds", AUTH_TIMEOUT_SECONDS)
            environ["kubeconfig.failure"] = "authentication_timeout"
            return page(start_response, HTTPStatus.SERVICE_UNAVAILABLE,
                        "<p>Превышено время ожидания проверки Active Directory.</p>" + FORM)
        except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
            LOG.error("AD authentication worker request failed (%s)", type(exc).__name__)
            environ["kubeconfig.failure"] = "authentication_worker_error"
            return page(start_response, HTTPStatus.SERVICE_UNAVAILABLE,
                        "<p>Не удалось выполнить проверку Active Directory.</p>" + FORM)

        status = auth["status"]
        if status == "invalid_form":
            environ["kubeconfig.failure"] = "invalid_form"
            return page(start_response, HTTPStatus.BAD_REQUEST, "<p>Проверьте имя и пароль.</p>" + FORM)
        if status in ("invalid_password_or_account_restricted", "unknown_or_unusable_account"):
            environ["kubeconfig.failure"] = status
            environ["kubeconfig.attempted_username"] = auth["username"]
            return page(start_response, HTTPStatus.FORBIDDEN, "<p>Имя или пароль не подтверждены.</p>" + FORM)
        if status == "ldap_error":
            environ["kubeconfig.failure"] = "ldap_error"
            message = auth["message"]
            return page(start_response, HTTPStatus.SERVICE_UNAVAILABLE, f"<p>{html.escape(message)}</p>" + FORM)

        username = auth["username"]
        try:
            kubeconfig = issue_kubeconfig(config["kubernetes"], username)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            LOG.error("Certificate issuance failed (%s)", type(exc).__name__)
            return page(start_response, HTTPStatus.SERVICE_UNAVAILABLE, "<p>Выпуск сертификата недоступен.</p>" + FORM)

        environ["kubeconfig.issued_to"] = username.lower()
        return kubeconfig_page(page, start_response, kubeconfig, certificate_days)

    log_startup("userpass", VERSION)
    return audit_requests(application, "userpass", certificate_days)


if __name__ == "__main__":
    if sys.argv[1:] == ["--authenticate"]:
        sys.exit(authentication_worker())
    config = load_config()
    serve_backend(config["backend"], create_app(config))
