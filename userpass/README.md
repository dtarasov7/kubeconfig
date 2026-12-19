# Выдача kubeconfig с паролем AD

Версия `v1.5.0` отображается внизу веб-страницы и записывается в журнал при запуске. [История версий](CHANGELOG.md)

Пользователь открывает форму по HTTPS и вводит `sAMAccountName` и пароль Active Directory. Backend ищет единственную учётную запись в заданной ветке AD по LDAPS и проверяет пароль через LDAP bind с найденным DN. После успешного входа OpenSSL создаёт новый ключ RSA и CSR, подписывает клиентский сертификат и выводит в браузере готовый kubeconfig в формате YAML. Файл содержит адрес API, цепочку доверия для API, клиентский сертификат и закрытый ключ пользователя.

Имя пользователя Kubernetes берётся из `sAMAccountName` и приводится к нижнему регистру. Например, если в AD хранится `Ivan.Petrov`, имя `ivan.petrov` попадёт в `CN` и должно использоваться в RBAC. Сервис не включает группы AD в сертификат и не меняет RBAC. [Аутентификация клиентским сертификатом в Kubernetes](https://kubernetes.io/docs/reference/access-authn-authz/authentication/#x509-client-certificates)

## Обработка пароля

Основной процесс Python передаёт байты формы и настройки AD в stdin нового процесса того же приложения. Дочерний процесс разбирает форму, подключается к AD и возвращает подтверждённое имя или причину отказа. Пароль пользователя не передаётся через аргументы запуска, переменные окружения, файлы или результат проверки.

Основной процесс ждёт завершения дочернего и только после успешной проверки запускает OpenSSL. Если проверка превышает 30 секунд, основной процесс принудительно завершает дочерний и ждёт его остановки. Срок относится к работе дочернего процесса после запуска. Для ожидания полного ответа от бэкенда в nginx используется `proxy_read_timeout 85s`.

После передачи формы основной процесс затирает собственный массив байтов. В nginx, TLS, WSGI и ядре могут оставаться копии запроса. Завершение дочернего процесса освобождает его адресное пространство, но не гарантирует физического затирания оперативной памяти или swap. Оба процесса работают под одной учётной записью systemd.

## Настройка

На сервере нужны Python 3.8 с pip, OpenSSL 1.1.1 или новее, nginx с HTTPS и systemd. systemd запускает [app.py](app.py) напрямую через Python 3.8. Локальный сервер использует стандартную библиотеку Python и обслуживает по одному запросу за раз. Зависимость `ldap3` устанавливается в каталог `vendor/`. [issuer_common.py](../issuer_common.py) содержит общую логику выпуска kubeconfig.

Заполните `issuer.ini.example` и сохраните его на сервере как `/etc/kubeconfig-issuer/issuer.ini`.

| Параметры | Значение |
| --- | --- |
| `[web] origin` | Публичный HTTP- или HTTPS-адрес формы с именем хоста в нижнем регистре, без завершающего слеша. Укажите порт, если он отличается от стандартного порта схемы. |
| `[ad] host`, `port`, `tls`, `ca_cert` | Имя контроллера, порт, переключатель LDAPS и PEM-файл доверенного CA при включённом TLS. |
| `[ad] base_dn`, `bind_dn`, `bind_password` | Ветка поиска пользователей и реквизиты отдельной учётной записи AD с доступом на чтение этой ветки. Сервис подключается к одному домену. |
| `[kubernetes] name`, `server` | Имя кластера в kubeconfig и адрес `https://хост:порт`, доступный пользователям. DNS-имя или IP должен входить в SAN сертификата API. |
| `client_ca_cert`, `client_ca_key` | PEM-сертификат подписывающего CA и соответствующий незашифрованный ключ. API-сервер должен доверять этому CA через `--client-ca-file`. Шаблон рассчитан на прямую подпись CA, которому доверяет API-сервер. |
| `api_ca_cert` | PEM-файл с доверенными CA для TLS-сертификата API. Если API и клиентские сертификаты используют один CA, можно указать один сертификат в обеих настройках. |
| `certificate_days`, `openssl` | Срок действия в сутках, по умолчанию 365, и абсолютный путь к OpenSSL. |

## Установка на сервере

Команды выполняются от `root` из корня репозитория. В примере `nginx` — имя пользователя рабочих процессов nginx. На Debian и Ubuntu обычно требуется `www-data`.

```bash
getent group kubeconfig-web >/dev/null || groupadd --system kubeconfig-web
id kubeconfig >/dev/null 2>&1 || useradd --system --gid kubeconfig-web --no-create-home --shell /sbin/nologin kubeconfig

install -d -m 0755 /opt/kubeconfig-issuer /etc/kubeconfig-issuer
install -m 0644 userpass/app.py userpass/requirements.txt issuer_common.py /opt/kubeconfig-issuer/
python3.8 -m pip install --target /opt/kubeconfig-issuer/vendor -r /opt/kubeconfig-issuer/requirements.txt

install -o kubeconfig -m 0400 userpass/issuer.ini.example /etc/kubeconfig-issuer/issuer.ini
install -m 0644 userpass/kubeconfig-issuer.service /etc/systemd/system/
install -m 0644 userpass/nginx.conf.example /etc/nginx/conf.d/kubeconfig-issuer.conf
```

Сервис поддерживает Python-пакет `ldap3` версии 2.9, включая 2.9.1. Если он уже доступен системному Python 3.8, строку установки через pip можно пропустить. Версию и путь к модулю можно проверить командой `/usr/bin/python3.8 -c 'import ldap3; print(ldap3.__version__, ldap3.__file__)'`.

Заполните установленный `issuer.ini` от `root`. Скопируйте сертификаты CA в указанные пути. Для `client_ca_key` установите владельца `kubeconfig` и режим `0400`. Права чтения INI и ключа CA нужны только backend и администратору сервера. При включённом SELinux политика должна разрешать nginx подключаться к TCP-порту backend.

Для HTTPS между nginx и Python выпустите отдельный серверный сертификат у внутреннего CA с SAN `DNS:kubeconfig-backend.example.com` или измените `proxy_ssl_name` в nginx под фактический SAN. DNS-запись для этого имени не нужна. Оно используется для проверки сертификата при подключении по TCP к `127.0.0.1:8443`.

```bash
mkdir -p /etc/nginx/tls
install -m 0644 backend.fullchain.pem /etc/kubeconfig-issuer/backend.fullchain.pem
install -o kubeconfig -m 0400 backend.key /etc/kubeconfig-issuer/backend.key
install -m 0644 backend-ca.pem /etc/nginx/tls/kubeconfig-userpass-backend-ca.pem
```

В конфигурации nginx замените `server_name` и пути к сертификату HTTPS и его ключу. Шаблон ограничивает частоту POST-запросов по IP. Если перед nginx стоит балансировщик, настройте определение IP клиента через доверенные адреса прокси или скорректируйте лимит под общие IP. Доступ к сервису подписи ограничьте внутренней сетью или VPN. Доступ к ключу CA позволяет выпускать сертификаты с произвольной идентичностью в кластере. Уже выпущенный сертификат действует до истечения срока даже после блокировки учётной записи AD.

```bash
nginx -t
systemctl daemon-reload
systemctl enable --now kubeconfig-issuer
systemctl restart nginx
```

После изменения `issuer.ini` выполните `systemctl restart kubeconfig-issuer`.

Проверьте строку `Kubeconfig issuer (userpass) v1.5.0 started` в `journalctl -u kubeconfig-issuer`.

## Проверка после установки

Откройте форму по адресу из `[web] origin`. Проверьте, что неверный пароль отклоняется, а действующий пароль выдаёт kubeconfig. Скопируйте его целиком в локальный файл с правами `0600`.

```bash
chmod 600 ./kubeconfig
kubectl --kubeconfig=./kubeconfig config view --minify
kubectl --kubeconfig=./kubeconfig auth can-i get pods -n default
```

Ответ `no` означает, что запрошенное действие запрещено правилами авторизации. Для проверки конкретного разрешения используйте операцию и namespace, на которые у пользователя есть назначенные права. [Формат kubeconfig](https://kubernetes.io/docs/reference/config-api/kubeconfig.v1/)

Python слушает HTTPS на `127.0.0.1:8443`. Параметры `[backend] host` и `port` в INI должны совпадать с адресом upstream в nginx. Если nginx и Python размещены на разных серверах, укажите внутренний IPv4-адрес Python в обоих файлах и разрешите доступ к порту только серверу nginx.

### Работа по HTTP и LDAP без TLS

Каждый участок настраивается независимо. По умолчанию используется TLS.

- **Python → AD.** Для LDAPS задайте `[ad] tls = true`, `port = 636` и `ca_cert`. Для обычного LDAP задайте `tls = false` и `port = 389` или фактический порт контроллера. В этом режиме `ca_cert` можно убрать. LDAP Simple Bind передаёт пароли сервисной и пользовательской учётных записей открытым текстом. Контроллер с обязательной LDAP-подписью может отклонить такой вход. [Политика LDAP signing в AD](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server)
- **nginx → Python.** Задайте `[backend] tls = false` и замените `proxy_pass https://kubeconfig_issuer;` на `proxy_pass http://kubeconfig_issuer;`. Уберите директивы `proxy_ssl_*`. Поля `certificate` и `key` для этого режима можно убрать. Оставьте upstream на loopback.
- **Браузер → nginx.** Замените `listen 443 ssl;` на `listen 80;`, уберите директивы `ssl_*` и заголовок Strict-Transport-Security. Установите `[web] origin = http://kubeconfig.example.com` с фактическим именем и портом, если он отличается от 80. Браузер передаёт пароль и получает закрытый ключ по незашифрованному соединению. Такой режим подходит для изолированного тестового стенда.

Выполните `nginx -t`, перезапустите `kubeconfig-issuer` и перечитайте конфигурацию nginx. Для прямой проверки HTTP-бэкенда выполните `curl --fail http://127.0.0.1:8443/`.

### Диагностика входа

При HTTP 403 из-за Origin страница показывает полученное и ожидаемое значения. Открывайте форму по адресу из `[web] origin`. Схема, имя и нестандартный порт должны совпадать. Если заголовок отсутствует, проверьте `proxy_set_header Origin $http_origin;` в nginx и другие прокси на пути запроса.

При сбое LDAP страница показывает этап операции, режим подключения, порт и код LDAP либо тип сетевой ошибки. Проверьте `journalctl -u kubeconfig-issuer -n 50` для получения адреса контроллера и подробностей отказа. Для LDAP на 389 проверьте `[ad] tls = false` и политику контроллера. Коды 8 и 13 указывают на требования к защите подключения. При ошибке служебного входа с кодом 49 проверьте служебную учётную запись.

В аудите `authentication_timeout` означает, что дочерняя проверка не уложилась в 30 секунд. `authentication_worker_error` означает сбой запуска, завершения или чтения результата дочернего процесса. При таком отказе проверьте журнал и наличие `ldap3` в среде сервиса.

По умолчанию клиентский сертификат выпускается на 365 дней. Срок задаётся параметром `[kubernetes] certificate_days`. При выпуске сервис не сравнивает его с оставшимся сроком CA. Если CA истечёт раньше, Kubernetes может перестать принимать клиентский сертификат раньше указанной в нём даты.

### Дополнительный текст страницы и журнал выдачи

Для текста под формой добавьте необязательный параметр `footer_html` в существующую секцию `[web]`. Используйте доверенный HTML администратора, например `footer_html = <p>Поддержка<br>support@example.com</p>`. Для нескольких строк сделайте отступ на каждой строке продолжения.

События с меткой `kubeconfig_audit` записываются в журнал systemd. Успешная выдача содержит дату UTC, имя пользователя и срок сертификата в днях. Отказ содержит дату и причину. Если учётная запись не найдена или AD отверг пользовательский вход, поле `attempted_username` содержит введённое имя. Пароли, одноразовые коды, токены и содержимое kubeconfig в эти события не включаются.

```bash
journalctl -u kubeconfig-issuer --no-pager | grep -F kubeconfig_audit
```
