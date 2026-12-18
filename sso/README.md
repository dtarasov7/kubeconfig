# Выдача kubeconfig через корпоративный SSO

Этот вариант рассчитан на существующий SSO с OpenID Connect. Пользователь открывает `https://config-sso.xx.local/`, входит у корпоративного провайдера и нажимает «Создать kubeconfig». OAuth2 Proxy подтверждает SSO-сессию, а Python выпускает клиентский сертификат через OpenSSL. Версия `v1.0.0` отображается на странице и в журнале запуска. [Схема PlantUML](sso-login.puml) · [История версий](CHANGELOG.md)

## Настройка корпоративного провайдера

Зарегистрируйте отдельное серверное приложение OIDC с `client_id`, секретом и точным callback `https://config-sso.xx.local/oauth2/callback`. Используйте Authorization Code, PKCE `S256` и возврат через query. Для шаблона нужен один issuer с OIDC Discovery и ID-токеном, содержащим `sub` и `email`. Провайдер определяет правила входа, MFA и доступ к приложению. Адрес `https://sso.xx.local/realms/example` в шаблоне условный. Подставьте значение `issuer` вашего провайдера. [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html)

Для каждого разрешённого пользователя внесите в `[subjects]` значение `sub` из доверенного источника, например из данных клиента в административном интерфейсе провайдера. Используйте `sub`, выданный именно этому OIDC-клиенту. Левая часть — имя Kubernetes для `CN`, правая — `sub`. Сопоставление учитывает регистр. При смене issuer или клиента заново проверьте все привязки. Без сопоставления Python возвращает `403`. Права на ресурсы Kubernetes назначаются через RBAC.

```ini
[subjects]
ivanov = 3ad210e1-58f0-47c9-90f4-fc00db821ce0
```

## Установка на config-sso.xx.local

Потребуются Python 3.8 с `venv`, OpenSSL, systemd и nginx с `ngx_http_auth_request_module`. Установите OAuth2 Proxy `v7.15.6` по пути `/usr/local/bin/oauth2-proxy` из официального релиза для архитектуры сервера и сверьте контрольную сумму. Сервис аутентификации будет слушать только `127.0.0.1:4180`. Если порт занят другой службой, измените его в обоих шаблонах. [Установка OAuth2 Proxy](https://oauth2-proxy.github.io/oauth2-proxy/installation/)

Выполните от root из корня репозитория. Подставьте фактического рабочего пользователя nginx в `usermod`, например `www-data`.

```bash
getent group kubeconfig-sso-web >/dev/null || groupadd --system kubeconfig-sso-web
getent group kubeconfig-oidc >/dev/null || groupadd --system kubeconfig-oidc
id kubeconfig >/dev/null 2>&1 || useradd --system --gid kubeconfig-sso-web --no-create-home --shell /sbin/nologin kubeconfig
id kubeconfig-oidc >/dev/null 2>&1 || useradd --system --gid kubeconfig-oidc --no-create-home --shell /sbin/nologin kubeconfig-oidc
usermod -aG kubeconfig-sso-web nginx

install -d -m 0755 /opt/kubeconfig-sso /etc/kubeconfig-sso
install -d -o root -g kubeconfig-oidc -m 0750 /etc/kubeconfig-oidc
install -m 0644 issuer_common.py sso/sso_issuer.py /opt/kubeconfig-sso/
python3.8 -m venv /opt/kubeconfig-sso/venv
/opt/kubeconfig-sso/venv/bin/python -m pip install -r sso/requirements.txt

install -o kubeconfig -m 0400 sso/issuer.ini.example /etc/kubeconfig-sso/issuer.ini
install -o root -g kubeconfig-oidc -m 0640 sso/oauth2-proxy.cfg.example /etc/kubeconfig-oidc/oauth2-proxy.cfg
install -m 0644 sso/kubeconfig-sso.service sso/kubeconfig-oauth2-proxy.service /etc/systemd/system/
install -m 0644 sso/nginx.conf.example /etc/nginx/conf.d/kubeconfig-sso.conf
```

1. В [конфигурации OAuth2 Proxy](oauth2-proxy.cfg.example) задайте `oidc_issuer_url`, `client_id` и допустимые домены адресов пользователей. При необходимости укажите внутренний CA провайдера через `provider_ca_files`. Сохраните OIDC client secret без завершающего перевода строки в `/etc/kubeconfig-oidc/client.secret`. Для первоначального запуска создайте независимый 32-байтный секрет cookie. Оба файла должны принадлежать `root:kubeconfig-oidc` и иметь режим `0640`. Смена секрета cookie завершает текущие сессии.
2. В [конфигурации Python](issuer.ini.example) задайте `[web] origin`, обязательное сопоставление `[subjects]`, URL Kubernetes API и пути к CA и ключу. Ключ CA Kubernetes должен быть читаем локальным пользователем `kubeconfig`. Шаблон использует режим `0400` и владельца `kubeconfig` для этого ключа. [Параметры Kubernetes](../userpass/README.md#настройка)
3. Установите сертификат HTTPS для сайта по путям `ssl_certificate` и `ssl_certificate_key` из [шаблона nginx](nginx.conf.example). Для Gunicorn выпустите отдельный сертификат с SAN `DNS:kubeconfig-backend.config-sso.xx.local`. nginx подключается через Unix-сокет, поэтому это имя служит для проверки сертификата и DNS-запись для него не требуется. [Проверка сертификата сервером nginx](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ssl_verify)

```bash
# Только для первой настройки секрета cookie.
install -o root -g kubeconfig-oidc -m 0640 /dev/null /etc/kubeconfig-oidc/cookie.secret
openssl rand -out /etc/kubeconfig-oidc/cookie.secret 32

# backend.fullchain.pem содержит серверный сертификат и промежуточные CA при наличии.
mkdir -p /etc/nginx/tls
install -m 0644 backend.fullchain.pem /etc/kubeconfig-sso/backend.fullchain.pem
install -o kubeconfig -m 0400 backend.key /etc/kubeconfig-sso/backend.key
install -m 0644 backend-ca.pem /etc/nginx/tls/kubeconfig-sso-backend-ca.pem

nginx -t
systemctl daemon-reload
systemctl enable --now kubeconfig-oauth2-proxy kubeconfig-sso
systemctl restart nginx
```

Если меняете публичное имя сайта, обновите `server_name`, TLS-сертификат nginx, `origin` и callback на стороне OAuth2 Proxy и провайдера. После правок перезапустите соответствующий сервис. В `journalctl -u kubeconfig-sso` появится `Kubeconfig issuer (sso) v1.0.0 started`.

## Как проверяется запрос

nginx передаёт cookie внутреннему `/oauth2/auth` при GET и POST на `/`. OAuth2 Proxy проверяет сессию и передаёт `sub` через `X-Auth-Request-User`. nginx берёт значение только из ответа этого подзапроса, сам формирует `X-Kubeconfig-Subject` и пересылает запрос Python по HTTPS через закрытый Unix-сокет. Для POST Python также проверяет `Origin` и выпускает сертификат с именем из `[subjects]`. [Интеграция OAuth2 Proxy с nginx](https://oauth2-proxy.github.io/oauth2-proxy/configuration/integrations/nginx/)

Доступ к сокету Python даёт возможность передавать утверждения о личности. Оставьте группу `kubeconfig-sso-web` только у доверенных процессов nginx и Gunicorn. OAuth2 Proxy работает от отдельного пользователя `kubeconfig-oidc`, который читает секреты OIDC и cookie. Python получает от nginx только подтверждённый идентификатор и данные, необходимые для HTTP-запроса.

## Проверка после установки

- В приватном окне откройте `https://config-sso.xx.local/`. После входа проверьте имя Kubernetes на форме, нажмите кнопку и проверьте kubeconfig командой `kubectl --kubeconfig ./kubeconfig config view --minify`.
- Проверьте учётную запись без строки в `[subjects]`. Сервис должен вернуть `403`. Запрос с подставленным `X-Kubeconfig-Subject` и без действующей SSO-сессии должен перенаправить на вход.
- Для отладки проверьте `journalctl -u kubeconfig-oauth2-proxy -u kubeconfig-sso`. При ошибке `502` проверьте наличие сокета, сертификат Gunicorn и CA, настроенный в nginx. Ошибка callback обычно требует сверки issuer, redirect URI, времени сервера и доверия к HTTPS провайдера.
