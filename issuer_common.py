import base64
from datetime import datetime, timezone
import configparser
import hashlib
import html
import json
import logging
import os
import secrets
import ssl
import subprocess
from socketserver import TCPServer
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer
from http import HTTPStatus
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit


def load_config(*, preserve_key_case=False):
    """Загрузить и проверить конфигурацию из KUBECONFIG_ISSUER_CONFIG.

    Параметры
        preserve_key_case (bool) — сохранять исходный регистр ключей INI.
    Возвращает
        ConfigParser с настройками сервиса.
    Исключения
        KeyError при отсутствии переменной окружения или обязательного параметра.
        ValueError при неверных настройках, OSError при сбое чтения файлов,
        configparser.Error при ошибке разбора INI.
    """
    config = configparser.ConfigParser(interpolation=None)
    if preserve_key_case:
        config.optionxform = str
    with open(os.environ["KUBECONFIG_ISSUER_CONFIG"], encoding="utf-8") as source:
        config.read_file(source)

    for section, option in (("web", "origin"), ("kubernetes", "server")):
        url = urlsplit(config[section][option])
        schemes = ("http", "https") if section == "web" else ("https",)
        if (url.scheme not in schemes or not url.hostname or "@" in url.netloc
                or url.path or url.query or url.fragment or url.port == 0):
            raise ValueError(f"[{section}] {option}: expected an origin with scheme in {schemes}")
        if config[section][option] != f"{url.scheme}://{url.netloc}":
            raise ValueError(f"[{section}] {option}: expected a canonical origin")

    cluster = config["kubernetes"]
    if not cluster["name"]:
        raise ValueError("[kubernetes] name is required")

    for name in ("client_ca_cert", "client_ca_key", "api_ca_cert"):
        validate_file(cluster, name)
    if not os.path.isabs(cluster["openssl"]) or not os.access(cluster["openssl"], os.X_OK):
        raise ValueError("[kubernetes] openssl must be an absolute executable path")
    return config


def validate_file(section, name):
    """Проверить, что настройка указывает на читаемый непустой файл.

    Параметры
        section (SectionProxy) — секция INI с путём к файлу.
        name (str) — имя параметра.
    Исключения
        KeyError при отсутствии параметра, ValueError при относительном пути
        или пустом файле, OSError при сбое чтения.
    """
    path = Path(section[name])
    if not path.is_absolute():
        raise ValueError(f"{name} must be an absolute path")
    with path.open("rb") as source:
        if not source.read(1):
            raise ValueError(f"{name} is empty")


def log_startup(mode, version):
    """Записать в журнал версию запущенного приложения.

    Параметры
        mode (str) — имя варианта аутентификации.
        version (str) — версия варианта.
    """
    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger("kubeconfig")
    logger.info("Kubeconfig issuer (%s) %s started", mode, version)


def valid_username(value):
    """Проверить, допустимо ли имя как значение CN сертификата.

    Параметры
        value (str) — имя пользователя.
    Возвращает
        bool — имя содержит от 1 до 64 допустимых печатных символов.
    """
    # Запрещённые символы sAMAccountName включают разделители полей OpenSSL -subj.
    forbidden = r'"/\[]:;|=,+*?<>'
    return (1 <= len(value) <= 64
            and all(char not in forbidden and char.isprintable() for char in value))


def issue_kubeconfig(cluster, username, *, groups=()):
    """Выпустить клиентский сертификат и собрать kubeconfig.

    Параметры
        cluster (SectionProxy) — адрес API, параметры CA, срок и путь к OpenSSL.
        username (str) — подтверждённое имя для поля CN.
        groups — подтверждённые имена групп для отдельных полей O.
    Возвращает
        str с kubeconfig в формате YAML и встроенными сертификатами и ключом.
    Исключения
        ValueError при недопустимом имени, OSError при сбое работы с файлами
        или запуске OpenSSL, subprocess.SubprocessError при сбое или тайм-ауте OpenSSL.
    """
    username = username.lower()
    if not valid_username(username):
        raise ValueError("Invalid certificate subject")
    subject = f"/CN={username}"
    for group in groups:
        if not group or "\0" in group or group.startswith("system:"):
            raise ValueError("Invalid certificate group")
        escaped_group = group.replace("\\", "\\\\").replace("/", "\\/").replace("+", "\\+")
        subject += f"/O={escaped_group}"
    days = cluster.getint("certificate_days", fallback=365)
    cluster_name = cluster["name"]

    def openssl(*args):
        """Выполнить команду OpenSSL с ограничением времени.

        Параметры
            *args (str | Path) — подкоманда и её аргументы.
        Возвращает
            None при успешном завершении.
        Исключения
            OSError при сбое запуска, subprocess.SubprocessError при сбое или тайм-ауте.
        """
        subprocess.run([cluster["openssl"], *args], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                       timeout=10, check=True)

    with TemporaryDirectory(prefix="kubeconfig-") as directory:
        work = Path(directory)
        spec = work / "openssl.cnf"
        # Профиль разрешает клиентскую аутентификацию и запрещает подпись сертификатов.
        # Длинные DN могут превышать стандартный лимит OpenSSL для поля O.
        group_config = ("openssl_conf = init\n[init]\nstbl_section = strings\n"
                        "[strings]\norganizationName = min:1,max:2147483647\n") if groups else ""
        spec.write_text(group_config + "[req]\ndistinguished_name = dn\n[dn]\n"
                        "[client]\nbasicConstraints = critical,CA:FALSE\n"
                        "keyUsage = critical,digitalSignature\n"
                        "extendedKeyUsage = clientAuth\n", encoding="ascii")
        key, csr, cert = (work / name for name in ("client.key", "client.csr", "client.crt"))
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-utf8", "-sha256",
                "-config", spec, "-subj", subject, "-keyout", key, "-out", csr)
        # Случайный положительный номер позволяет обойтись без общего файла номеров.
        serial = f"0x{secrets.randbits(159) or 1:x}"
        openssl("x509", "-req", "-in", csr, "-CA", cluster["client_ca_cert"],
                "-CAkey", cluster["client_ca_key"], "-passin", "pass:",
                "-set_serial", serial, "-days", str(days), "-sha256",
                "-extfile", spec, "-extensions", "client", "-out", cert)
        openssl("verify", "-purpose", "sslclient", "-partial_chain", "-CAfile",
                cluster["client_ca_cert"], cert)

        def encoded(path):
            """Закодировать содержимое файла для встраивания в kubeconfig.

            Параметры
                path (str | Path) — путь к сертификату или ключу.
            Возвращает
                str с содержимым файла в Base64.
            Исключения
                OSError при сбое чтения файла.
            """
            return base64.b64encode(Path(path).read_bytes()).decode("ascii")

        # Кавычки JSON совместимы со строковыми скалярами YAML и сохраняют тип значения.
        user = json.dumps(username, ensure_ascii=False)
        name = json.dumps(cluster_name, ensure_ascii=False)
        server = json.dumps(cluster["server"], ensure_ascii=False)
        ca_data = encoded(cluster["api_ca_cert"])
        cert_data = encoded(cert)
        key_data = encoded(key)
        return (
            "apiVersion: v1\n"
            "clusters:\n"
            "- cluster:\n"
            f'    certificate-authority-data: "{ca_data}"\n'
            f"    server: {server}\n"
            f"  name: {name}\n"
            "contexts:\n"
            "- context:\n"
            f"    cluster: {name}\n"
            f"    user: {user}\n"
            f"  name: {user}\n"
            f"current-context: {user}\n"
            "kind: Config\n"
            "preferences: {}\n"
            "users:\n"
            f"- name: {user}\n"
            "  user:\n"
            f'    client-certificate-data: "{cert_data}"\n'
            f'    client-key-data: "{key_data}"\n'
        )


COPY_STYLE = "#kubeconfig-output { width: 100%; box-sizing: border-box; }"
COPY_SCRIPT = """
(() => {
    const field = document.getElementById("kubeconfig-output");
    const button = document.getElementById("copy-kubeconfig");
    const status = document.getElementById("copy-status");

    button.addEventListener("click", async () => {
        if (navigator.clipboard && window.isSecureContext) {
            try {
                await navigator.clipboard.writeText(field.value);
                status.textContent = "Kubeconfig скопирован.";
                return;
            } catch (error) {
                // Некоторые браузеры запрещают Clipboard API даже в HTTPS.
            }
        }
        field.focus();
        field.select();
        try {
            if (document.execCommand("copy")) {
                status.textContent = "Kubeconfig скопирован.";
                return;
            }
        } catch (error) {
            // Если браузер запретил оба способа, текст остаётся выделенным.
        }
        status.textContent = "Текст выделен. Нажмите Ctrl+C или ⌘C, чтобы скопировать.";
    });
    button.hidden = false;
})();
"""


def kubeconfig_page(render, start_response, kubeconfig, days):
    """Показать готовый kubeconfig (str) через render (Callable) с кнопкой копирования.

    start_response (Callable) — функция ответа WSGI, days (int) — срок сертификата.
    Возвращает list[bytes] со страницей выдачи.
    """
    return render(start_response, HTTPStatus.OK,
                  f'<p>Срок действия клиентского сертификата в днях — <strong>{days}</strong>.</p>'
                  '<p><label for="kubeconfig-output">Сохраните содержимое в файл kubeconfig.</label></p>'
                  f'<textarea id="kubeconfig-output" rows="24" wrap="off" readonly>{html.escape(kubeconfig)}</textarea>'
                  '<p><button id="copy-kubeconfig" type="button" hidden>Скопировать kubeconfig</button> '
                  '<span id="copy-status" role="status"></span></p>'
                  '<p><a href="/">Вернуться к форме</a></p>', copy_controls=True)


def page(start_response, status, content, extra_headers=(), *, version, footer_html="", copy_controls=False):
    """Сформировать HTML-ответ WSGI с запретом кеширования.

    Параметры
        start_response (Callable) — функция WSGI для отправки статуса и заголовков.
        status (HTTPStatus) — статус ответа.
        content (str) — готовый HTML-фрагмент с экранированными внешними значениями.
        extra_headers (Iterable[tuple[str, str]]) — дополнительные заголовки.
        version (str) — версия сервиса для подписи страницы.
        footer_html (str) — доверенный HTML из конфигурации администратора.
        copy_controls (bool) — включить стили и скрипт для страницы выдачи.
    Возвращает
        list[bytes] с HTML-страницей в UTF-8.
    """
    policy = "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    style = script = ""
    if copy_controls:
        # CSP разрешает только точное содержимое встроенных стилей и скрипта.
        for directive, source in (("style-src", COPY_STYLE), ("script-src", COPY_SCRIPT)):
            digest = base64.b64encode(hashlib.sha256(source.encode("utf-8")).digest()).decode("ascii")
            policy += f"; {directive} 'sha256-{digest}'"
        style = f"<style>{COPY_STYLE}</style>"
        script = f"<script>{COPY_SCRIPT}</script>"
    data = ("<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            f"<title>Создание kubeconfig</title>{style}</head><body><main>"
            f"<h1>Создание kubeconfig</h1>{content}</main>"
            f"{footer_html}<footer><small>Версия {html.escape(version)}</small></footer>{script}</body></html>").encode("utf-8")
    start_response(f"{status.value} {status.phrase}", [
        ("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(data))),
        ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "same-origin"),
        ("Content-Security-Policy", policy),
        *extra_headers,
    ])
    return [data]


def audit_requests(application, mode, days):
    """Обернуть приложение WSGI и записывать результаты выдачи в журнал systemd.

    application (Callable) — приложение, mode (str) — вариант входа,
    days (int) — срок выдаваемого сертификата. Возвращает Callable WSGI.
    """
    logger = logging.getLogger("kubeconfig.audit")

    def record(outcome, **fields):
        """Записать исход outcome (str) и поля события fields без секретов."""
        event = dict(date=datetime.now(timezone.utc).isoformat(), mode=mode,
                     outcome=outcome, **fields)
        level = logging.INFO if outcome == "issued" else logging.WARNING
        logger.log(level, "kubeconfig_audit %s", json.dumps(event, ensure_ascii=False))

    def audited(environ, start_response):
        """Обработать запрос WSGI (dict, Callable) и вернуть ответ приложения."""
        status_code = None

        def capture(status, headers, exc_info=None):
            """Передать статус (str), заголовки (list) и исключение WSGI."""
            nonlocal status_code
            result = start_response(status, headers, exc_info) if exc_info else start_response(status, headers)
            status_code = int(status.split()[0])
            return result

        try:
            response = application(environ, capture)
        except Exception as exc:
            record("failed", reason="program_error", error_type=type(exc).__name__)
            raise
        if status_code == 200 and "kubeconfig.issued_to" in environ:
            record("issued", username=environ["kubeconfig.issued_to"], certificate_days=days)
        elif status_code is not None and status_code >= 400:
            default_reason = "program_error" if status_code >= 500 else "request_rejected"
            fields = {}
            if "kubeconfig.attempted_username" in environ:
                fields["attempted_username"] = environ["kubeconfig.attempted_username"]
            record("failed", reason=environ.get("kubeconfig.failure", default_reason),
                   http_status=status_code, **fields)
        return response

    return audited


class PrivateHandler(WSGIRequestHandler):
    """Обработчик без записи кода OIDC из URL в журнал."""

    def log_request(self, code="-", size="-"):
        """Записать только статус ответа code и размер size (int или str)."""
        logging.getLogger(__name__).debug("HTTP %s bytes=%s", code, size)


class TCPWSGIServer(WSGIServer):
    """Сервер HTTP или HTTPS для запросов nginx по TCP IPv4."""

    def server_bind(self):
        """Привязать TCP-адрес и настроить окружение WSGI."""
        TCPServer.server_bind(self)
        self.server_name = "localhost"
        self.server_port = self.server_address[1]
        self.setup_environ()

    def get_request(self):
        """Принять соединение с тайм-аутом и применить TLS, если он включён."""
        connection, address = super().get_request()
        try:
            connection.settimeout(5)
            if self.tls is not None:
                connection = self.tls.wrap_socket(connection, server_side=True)
            return connection, address
        except OSError:
            connection.close()
            raise


def serve_backend(settings, application):
    """Запустить последовательный сервер HTTP или HTTPS по TCP.

    Параметры
        settings (SectionProxy) — секция backend с адресом и файлами TLS.
        application (Callable) — приложение WSGI.
    Возвращает
        None после остановки. При ошибках конфигурации возникает ValueError,
        при сбое TLS или привязки порта — OSError.
    """
    host = settings["host"]
    port = settings.getint("port")
    if not host or not 1 <= port <= 65535:
        raise ValueError("[backend] expected host and port between 1 and 65535")
    tls = None
    if settings.getboolean("tls", fallback=True):
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(settings["certificate"], settings["key"])
    with TCPWSGIServer((host, port), PrivateHandler) as server:
        server.tls = tls
        if tls is not None:
            server.base_environ["HTTPS"] = "on"
        server.set_app(application)
        server.serve_forever()
