import html
import logging
import re
import subprocess
from functools import partial
from http import HTTPStatus

from issuer_common import issue_kubeconfig, load_config, log_startup, page, valid_username


LOG = logging.getLogger(__name__)
VERSION = "v1.0.0"
render_page = partial(page, version=VERSION)
SUBJECT = re.compile(r"[\x21-\x7e]{1,255}")


def create_app():
    """Инициализировать WSGI-приложение для выдачи kubeconfig после входа через SSO.

    Возвращает
        Callable — обработчик запросов WSGI.
    Исключения
        ValueError при неверном или неоднозначном сопоставлении учётных записей,
        ошибки чтения или проверки конфигурации.
    """
    config = load_config(preserve_key_case=True)
    accounts = config["subjects"]
    names = {subject: username for username, subject in accounts.items()}
    if not names or len(names) != len(accounts) or any(
        not valid_username(username) or not SUBJECT.fullmatch(subject) or "," in subject
        for subject, username in names.items()
    ):
        raise ValueError("[subjects] expected distinct OIDC subjects mapped to valid Kubernetes usernames")

    def application(environ, start_response):
        """Показать форму или выпустить сертификат для подтверждённого пользователя.

        Параметры
            environ (dict) — окружение WSGI с данными запроса и идентичностью от nginx.
            start_response (Callable) — функция WSGI для отправки статуса и заголовков.
        Возвращает
            list[bytes] со страницей формы, результатом выдачи или сообщением об ошибке.
        """
        if environ["PATH_INFO"] != "/":
            return render_page(start_response, HTTPStatus.NOT_FOUND, "<p>Страница не найдена.</p>")

        # nginx создаёт этот заголовок только из ответа внутренней проверки сессии.
        subject = environ.get("HTTP_X_KUBECONFIG_SUBJECT", "")
        if not subject:
            return render_page(start_response, HTTPStatus.UNAUTHORIZED, "<p>Требуется вход через SSO.</p>")
        username = names.get(subject)
        if username is None:
            return render_page(start_response, HTTPStatus.FORBIDDEN,
                               "<p>Для вашей учётной записи не настроено имя Kubernetes.</p>")

        method = environ["REQUEST_METHOD"]
        if method == "GET":
            return render_page(start_response, HTTPStatus.OK,
                               f"<p>Имя Kubernetes: <strong>{html.escape(username)}</strong></p>"
                               '<form method="post" action="/">'
                               '<button type="submit">Создать kubeconfig</button></form>')
        if method != "POST":
            return render_page(start_response, HTTPStatus.METHOD_NOT_ALLOWED,
                               "<p>Метод недоступен.</p>", [("Allow", "GET, POST")])
        if environ.get("HTTP_ORIGIN") != config["web"]["origin"]:
            return render_page(start_response, HTTPStatus.FORBIDDEN, "<p>Запрос отклонён.</p>")

        try:
            kubeconfig = issue_kubeconfig(config["kubernetes"], username)
        except (OSError, subprocess.SubprocessError) as exc:
            LOG.error("Certificate issuance failed (%s)", type(exc).__name__)
            return render_page(start_response, HTTPStatus.SERVICE_UNAVAILABLE,
                               '<p>Выпуск сертификата недоступен. <a href="/">Вернуться к форме</a>.</p>')

        return render_page(start_response, HTTPStatus.OK,
                           '<p><label>Скопируйте содержимое в файл kubeconfig.<br>'
                           f'<textarea rows="24" cols="76" readonly>{html.escape(kubeconfig)}</textarea>'
                           '</label></p><p><a href="/">Вернуться к форме</a></p>')

    log_startup("sso", VERSION)
    return application
