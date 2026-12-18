import html
import logging
import ssl
import subprocess
from functools import partial
from http import HTTPStatus
from urllib.parse import parse_qs

from issuer_common import issue_kubeconfig, load_config, log_startup, page as render_page
from issuer_common import valid_username, validate_file, serve_backend


MAX_FORM_BYTES = 8192
VERSION = "v1.2.0"
LOG = logging.getLogger(__name__)
page = partial(render_page, version=VERSION)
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


def authenticate(ad, username, password):
    """Найти учётную запись в AD и проверить пароль через LDAPS.

    Параметры
        ad (SectionProxy) — настройки сервера, ветки поиска и сервисной учётной записи.
        username (str) — введённое короткое имя AD.
        password (str) — введённый пароль пользователя.
    Возвращает
        str с именем sAMAccountName из AD или None при отказе либо неоднозначном поиске.
    Исключения
        LDAPException или OSError при сбое обращения к каталогу.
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
    lookup = Connection(server, user=ad["bind_dn"], password=ad["bind_password"], **options)
    try:
        if not lookup.bind():
            raise LDAPException("Directory lookup bind failed")
        account_filter = f"(sAMAccountName={escape_filter_chars(username)})"
        lookup.search(ad["base_dn"], f"(&(objectCategory=person)(objectClass=user){account_filter})",
                      search_scope=SUBTREE, attributes=["sAMAccountName"],
                      size_limit=2, time_limit=5)
        result = lookup.result["result"]
        if result == 4:  # Число найденных записей превысило лимит поиска LDAP.
            return None
        if result != 0:
            raise LDAPException("Directory search failed")
        entries = [item for item in lookup.response if item["type"] == "searchResEntry"]
        if len(entries) != 1:
            return None
        entry = entries[0]
        names = next((values for attr, values in entry["attributes"].items()
                      if attr.lower() == "samaccountname"), [])
        if len(names) != 1 or not valid_username(names[0]) or not entry["dn"]:
            return None
    finally:
        lookup.unbind()

    # Проверяем пароль именно для DN найденной записи.
    login = Connection(server, user=entry["dn"], password=password, **options)
    try:
        if login.bind():
            return names[0]
        if login.result["result"] == 49:  # AD отклонил пароль или вход для этой записи.
            return None
        raise LDAPException("User bind failed")
    finally:
        login.unbind()


def read_credentials(environ):
    """Прочитать имя и пароль из тела формы входа.

    Параметры
        environ (dict) — окружение WSGI с длиной и потоком тела запроса.
    Возвращает
        tuple[str, str] с именем пользователя и паролем.
    Исключения
        ValueError при неверном размере, кодировке или составе полей.
    """
    length = int(environ.get("CONTENT_LENGTH") or "0")
    if not 0 < length <= MAX_FORM_BYTES:
        raise ValueError("Invalid body size")
    body = environ["wsgi.input"].read(length)
    if len(body) != length:
        raise ValueError("Incomplete body")
    fields = parse_qs(body.decode("ascii"), keep_blank_values=True, strict_parsing=True,
                      max_num_fields=2, errors="strict")
    if fields.keys() != {"username", "password"}:
        raise ValueError("Invalid form fields")
    username, = fields["username"]
    password, = fields["password"]
    if not valid_username(username) or not password or "\0" in password:
        raise ValueError("Invalid credentials format")
    return username, password


def create_app(config=None):
    """Инициализировать WSGI-приложение для входа по паролю AD.

    Параметры
        config (ConfigParser | None) — загруженная конфигурация или None для чтения INI.
    Возвращает
        Callable — обработчик запросов WSGI.
    Исключения
        ImportError при отсутствии ldap3, ошибки чтения или проверки конфигурации.
    """
    from ldap3.core.exceptions import LDAPException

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
        if environ.get("HTTP_ORIGIN") != config["web"]["origin"]:
            return page(start_response, HTTPStatus.FORBIDDEN, "<p>Запрос отклонён.</p>")
        if environ.get("CONTENT_TYPE", "").split(";", 1)[0] != "application/x-www-form-urlencoded":
            return page(start_response, HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "<p>Откройте форму входа.</p>")

        try:
            username, password = read_credentials(environ)
        except ValueError:
            return page(start_response, HTTPStatus.BAD_REQUEST, "<p>Проверьте имя и пароль.</p>" + FORM)

        try:
            username = authenticate(ad, username, password)
        except (LDAPException, OSError) as exc:
            LOG.error("Active Directory request failed (%s)", type(exc).__name__)
            return page(start_response, HTTPStatus.SERVICE_UNAVAILABLE, "<p>Active Directory недоступен.</p>" + FORM)
        if username is None:
            return page(start_response, HTTPStatus.FORBIDDEN, "<p>Имя или пароль не подтверждены.</p>" + FORM)

        try:
            kubeconfig = issue_kubeconfig(config["kubernetes"], username)
        except (OSError, subprocess.SubprocessError) as exc:
            LOG.error("Certificate issuance failed (%s)", type(exc).__name__)
            return page(start_response, HTTPStatus.SERVICE_UNAVAILABLE, "<p>Выпуск сертификата недоступен.</p>" + FORM)

        return page(start_response, HTTPStatus.OK,
                    '<p><label>Скопируйте содержимое в файл kubeconfig.<br>'
                    f'<textarea rows="24" cols="76" readonly>{html.escape(kubeconfig)}</textarea>'
                    '</label></p><p><a href="/">Вернуться к форме</a></p>')

    log_startup("userpass", VERSION)
    return application


if __name__ == "__main__":
    config = load_config()
    serve_backend(config["backend"], create_app(config))
