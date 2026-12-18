# Выдача kubeconfig через OpenID Connect

Версия `v1.4.0` · [Схема входа](sso-login.puml) · [История изменений](CHANGELOG.md)

Пользователь открывает `https://config-sso.xx.local/`. Если сессии ещё нет, браузер переходит на сайт корпоративного SSO. Пароль и MFA пользователь вводит только там. После возврата пользователь сверяет имя Kubernetes, нажимает «Создать kubeconfig» и сохраняет содержимое поля в файл с правами только для владельца. Внутри находится закрытый ключ.

nginx передаёт запросы на `/` и `/callback` по HTTPS на `127.0.0.1:8445` (TCP, HTTP/1.1). Python 3.8 запускается напрямую через systemd. Один процесс последовательно обрабатывает запросы. Пока он ждёт ответа SSO или OpenSSL, остальные запросы стоят в очереди. Сервис рассчитан на небольшую нагрузку.

## Что согласовать с администратором SSO

1. Зарегистрируйте конфиденциальное веб-приложение с точным адресом возврата `https://config-sso.xx.local/callback`. Код строит его из `[web] origin` без завершающего слеша.
2. Включите Authorization Code, возврат кода через GET (query), PKCE S256, аутентификацию клиента `client_secret_basic` и scope `openid`. Для шаблона также нужен `profile`, его можно убрать. Настройте правила входа и MFA на стороне провайдера.
3. Получите точный `issuer`, `client_id`, секрет и CA провайдера. Сервису нужен HTTPS-доступ к Discovery, token endpoint и JWKS. При запуске Python запрашивает `<issuer>/.well-known/openid-configuration` и сверяет issuer. После изменения адресов провайдера перезапустите сервис.
4. Провайдер должен подписывать ID-токен алгоритмом RS256 с `kid` и публиковать соответствующий RSA-ключ от 2048 бит в JWKS. Ожидается единственная аудитория этого клиента. Синхронизируйте время на серверах.
5. Получите из доверенного источника значение `sub` для пользователя именно у этого клиента и issuer. В [issuer.ini.example](issuer.ini.example) заполните секцию `[subjects]`. Например, для пользователя ivanov запись может выглядеть так.

```ini
[subjects]
ivanov = 3ad210e1-58f0-47c9-90f4-fc00db821ce0
```

Слева указано имя Kubernetes (CN сертификата), справа — подтверждённый идентификатор. Регистр идентификатора важен. Имя Kubernetes приводится к нижнему регистру. При смене клиента или провайдера перепроверьте все привязки. Без записей сервис не запустится. Неизвестный пользователь получает 403. Права RBAC назначаются отдельно.

## Как Python проверяет вход

- При первом GET Python создаёт случайные `state`, `nonce` и PKCE verifier. Браузер получает случайный идентификатор в cookie с атрибутами HttpOnly и SameSite=Lax. Для сайта по HTTPS также устанавливается Secure. Попытка действует 5 минут.
- На `/callback` Python сверяет состояние с попыткой этого браузера и однократно использует её. Код обменивается на токены по HTTPS с секретом клиента и verifier. При ошибке откройте главную страницу повторно.
- PyJWT проверяет подпись, срок, issuer и аудиторию. Python сверяет nonce, проверяет привязку sub и заменяет идентификатор cookie. На диск записываются данные сессии без токенов. Сессия действует до истечения ID-токена или `session_seconds` (1–3600 секунд), смотря что наступит раньше. Выход у провайдера не отзывает локальную сессию немедленно.
- При POST Python проверяет сессию и Origin. Имя из заголовков браузера не используется. OpenSSL выпускает сертификат с выбранным CN. Срок сертификата задаёт `certificate_days`, он независим от срока сессии.
- В `state_dir` имя файла — SHA-256 идентификатора cookie. Каталог выделите только этому процессу. Просроченные записи перестают действовать сразу, файлы старше часа удаляются при обработке запросов. При необходимости сброса всех сессий остановите сервис и очистите только его каталог состояния.

## Установка на Linux

Нужны nginx, systemd, OpenSSL, Python 3.8 и pip. Для проверки JWT используются PyJWT и cryptography. В Python 3.8 выбирайте совместимые пакеты из проверенного репозитория. Приведённые команды выполняются от root из корня проекта для новой установки.

```bash
getent group kubeconfig-sso-web >/dev/null || groupadd --system kubeconfig-sso-web
id kubeconfig >/dev/null 2>&1 || useradd --system --gid kubeconfig-sso-web --no-create-home --shell /sbin/nologin kubeconfig
install -d -m 0755 /opt/kubeconfig-sso /etc/kubeconfig-sso /etc/nginx/tls
install -d -o kubeconfig -g kubeconfig-sso-web -m 0700 /opt/kubeconfig-sso/state
install -m 0644 issuer_common.py sso/sso_issuer.py /opt/kubeconfig-sso/
python3.8 -m pip install --target /opt/kubeconfig-sso/vendor -r sso/requirements.txt
install -o kubeconfig -g kubeconfig-sso-web -m 0400 sso/issuer.ini.example /etc/kubeconfig-sso/issuer.ini
install -m 0644 sso/nginx.conf.example /etc/nginx/conf.d/kubeconfig-sso.conf
install -m 0644 sso/kubeconfig-sso.service /etc/systemd/system/
```

**Защитите секрет клиента.** Не храните рабочий INI в Git. Заполните `[web]`, `[sso]`, `[subjects]` и `[kubernetes]`. Укажите адрес API, CA для проверки API и пару `client_ca_cert` / `client_ca_key` для подписи клиентских сертификатов. Закрытый ключ подписания должен быть доступен только уполномоченному процессу. При совместном размещении вариантов для изоляции секретов назначьте им разные системные учётные записи.

### TLS

Подготовьте следующие файлы. Пути согласованы с шаблонами [nginx](nginx.conf.example) и [INI](issuer.ini.example).

| Назначение | Файлы |
| --- | --- |
| Браузер → nginx | `/etc/nginx/tls/kubeconfig-sso.fullchain.pem` и `kubeconfig-sso.key` для имени `config-sso.xx.local` |
| nginx → Python | `/etc/kubeconfig-sso/backend.fullchain.pem` и `backend.key`. В SAN укажите `DNS:kubeconfig-backend.config-sso.xx.local` согласно `proxy_ssl_name`. Соединение идёт на IP, запись DNS для этого имени не нужна |
| Доверие nginx к Python | `/etc/nginx/tls/kubeconfig-sso-backend-ca.pem` с CA, подписавшим сертификат Python |
| Доверие Python к SSO | `/etc/kubeconfig-sso/sso-ca.pem` с CA провайдера |

В fullchain первым идёт серверный сертификат, далее промежуточные. Для ключа Python задайте владельца kubeconfig и права 0400. При изменении порта исправьте одновременно `[backend] port` и upstream nginx.

### Запуск и проверка

```bash
nginx -t
systemctl daemon-reload
systemctl enable kubeconfig-sso
systemctl restart kubeconfig-sso
systemctl reload nginx
journalctl -u kubeconfig-sso -n 30
curl --noproxy '*' --resolve kubeconfig-backend.config-sso.xx.local:8445:127.0.0.1 \
  --cacert /etc/nginx/tls/kubeconfig-sso-backend-ca.pem \
  -sS -o /dev/null -w '%{http_code}\n' https://kubeconfig-backend.config-sso.xx.local:8445/
```

Ожидается 302. Откройте сайт в браузере и пройдите полный вход. При 401 проверьте время, параметры OIDC, cookie и адрес возврата. При 403 проверьте sub и Origin. При 502 проверьте журнал, TCP-порт, цепочку TLS и SAN. Не публикуйте URL callback, cookie и содержимое kubeconfig.

### Работа по HTTP

Python обращается к OIDC-провайдеру по HTTPS. Если провайдер использует AD, параметры подключения к каталогу задаются в самом провайдере.

- **nginx → Python.** Задайте `[backend] tls = false`, смените `proxy_pass` на `http://kubeconfig_sso_backend` и уберите директивы `proxy_ssl_*`. Поля `certificate` и `key` для транспорта Python можно убрать. Сохраните upstream на loopback.
- **Браузер → nginx.** Замените `listen 443 ssl;` на `listen 80;`, уберите директивы `ssl_*` и заголовок Strict-Transport-Security. Установите `[web] origin = http://config-sso.xx.local`. Зарегистрируйте точный `http://config-sso.xx.local/callback` у провайдера. Этот режим работает, только если провайдер разрешает HTTP callback для конфиденциального клиента. Код, cookie и выданный закрытый ключ проходят через HTTP. Используйте этот режим на изолированном тестовом стенде. [OIDC Core о redirect_uri](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest)

Выполните `nginx -t`, перезапустите `kubeconfig-sso` и перечитайте конфигурацию nginx. Для прямой проверки HTTP-бэкенда выполните `curl -i http://127.0.0.1:8445/`. Ожидается перенаправление на провайдера с кодом 302.

По умолчанию клиентский сертификат выпускается на 365 дней. Срок задаётся параметром `[kubernetes] certificate_days`. При выпуске сервис не сравнивает его с оставшимся сроком CA. Если CA истечёт раньше, Kubernetes может перестать принимать клиентский сертификат раньше указанной в нём даты.

### Дополнительный текст страницы и журнал выдачи

Для текста под формой добавьте необязательный параметр `footer_html` в существующую секцию `[web]`. Используйте доверенный HTML администратора, например `footer_html = <p>Поддержка<br>support@example.com</p>`. Для нескольких строк сделайте отступ на каждой строке продолжения.

События с меткой `kubeconfig_audit` записываются в журнал systemd. Успешная выдача содержит дату UTC, имя пользователя и срок сертификата в днях. Отказ содержит дату и причину. Пароли, одноразовые коды, токены и содержимое kubeconfig в эти события не включаются.

```bash
journalctl -u kubeconfig-sso --no-pager | grep -F kubeconfig_audit
```
