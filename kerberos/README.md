# Выдача kubeconfig для ivanov через Kerberos

Пользователь `ivanov@xx.local` работает на терминальном сервере `rd02.xx.local`. Там же он открывает веб-форму и запускает PowerShell. Контроллер `dc1.xx.local` выдаёт Kerberos-билет. На `config.xx.local` nginx принимает HTTPS, а Python проверяет билет и выпускает kubeconfig. Учётная запись `tuz@xx.local` владеет сервисным именем `HTTP/config.xx.local`. Python использует её сервисный ключ из файла keytab.

Здесь два разных объекта. **Kerberos-билет** получает и отправляет `curl.exe` автоматически. **Одноразовый код** из 24 символов возвращает Python после проверки билета. Именно этот код Иванов копирует из PowerShell в веб-форму. [Схема входа в PlantUML](kerberos-login.puml)

Версия `v1.4.0` отображается внизу веб-страницы и записывается в журнал при запуске. [История версий](CHANGELOG.md)

## Действия Иванова на rd02.xx.local

1. Войдите в Windows на `rd02.xx.local` под `ivanov@xx.local`. Откройте PowerShell в этой же RDP-сессии под своей учётной записью. Если это первый запуск, проверьте, что Windows может получить билет для сайта.

   ```powershell
   whoami /upn
   klist get HTTP/config.xx.local
   curl.exe --version
   ```

   Первая команда должна показать `ivanov@xx.local`. Вторая должна получить билет для `HTTP/config.xx.local` от домена `XX.LOCAL`. Для `curl.exe` нужна сборка с поддержкой SSPI/SPNEGO. [Microsoft klist](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/klist), [curl --negotiate](https://curl.se/docs/manpage.html#--negotiate)

2. На том же `rd02.xx.local` откройте в браузере **https://config.xx.local/**. Оставьте форму открытой. Она покажет команду с идентификатором текущего запроса. Скопируйте её в PowerShell и используйте `curl.exe` вместо `curl`, чтобы вызвать исполняемый файл Windows.

   ```powershell
   curl.exe --negotiate -u : --fail --data 'request=ИДЕНТИФИКАТОР_ИЗ_ФОРМЫ' 'https://config.xx.local/token'
   ```

   Подставляйте идентификатор из команды на странице. `-u :` включает Negotiate в curl. Windows SSPI берёт Kerberos-учётные данные из текущей сессии Иванова. Форма действительна 5 минут с момента открытия.

3. Скопируйте единственную строку из ответа терминала и вставьте её в поле **«Одноразовый код»** той же формы. Нажмите **«Создать kubeconfig»**. Код действует до 60 секунд в пределах срока формы. Обновление страницы создаёт новую форму с другой cookie, поэтому после обновления выполните новую команду.
4. Скопируйте kubeconfig в файл. При настройке `ivanov@XX.LOCAL = ivanov` клиентский сертификат будет выпущен с `CN=IVANOV`. Проверить доступ можно операцией, разрешённой для этого имени в RBAC.

   ```powershell
   kubectl --kubeconfig .\kubeconfig config view --minify
   kubectl --kubeconfig .\kubeconfig auth can-i get pods -n default
   ```

На Astra Linux вместо Windows SSPI используется Kerberos-кеш MIT. При отсутствии билета выполните `kinit ivanov@XX.LOCAL`, введите пароль только в приглашении `kinit`, затем выполните команду `curl` из открытой формы. Нужна сборка curl с GSS-API/SPNEGO и доступ клиента к доменному KDC. [MIT Kerberos kinit](https://web.mit.edu/kerberos/www/krb5-latest/doc/user/user_commands/kinit.html)

## Однократная настройка администратором

### На dc1.xx.local — SPN и keytab для tuz

Проверьте, что `config.xx.local` разрешается на сервер nginx, а HTTPS-сертификат содержит это имя в SAN и доверен на `rd02.xx.local`. Kerberos SPN должен совпадать с именем в URL. Время на трёх серверах должно быть синхронизировано.

В PowerShell на `dc1.xx.local` с правами управления `tuz` проверьте, за какой учётной записью закреплён SPN.

```powershell
setspn -Q HTTP/config.xx.local
```

Если найден другой владелец, согласуйте перенос SPN с администратором AD. Для этой схемы владельцем должен быть `tuz@xx.local`. Если уже есть рабочий keytab для этого SPN и актуального ключа `tuz`, используйте его. [Microsoft setspn](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/setspn)

Для нового файла выполните команду из каталога, доступного только администратору. Пример использует AES256 и предполагает, что этот тип шифрования разрешён доменом и учётной записью. `/pass '*'` запрашивает пароль `tuz` интерактивно, а `-setupn` сохраняет UPN учётной записи. Операция `ktpass` может сбросить пароль и сменить версию ключа `tuz`. Если эта учётная запись используется другими сервисами, согласуйте выпуск или ротацию с их владельцами. [Microsoft ktpass](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/ktpass)

```powershell
ktpass /target dc1.xx.local /princ HTTP/config.xx.local@XX.LOCAL /mapuser tuz@xx.local /mapop add /ptype KRB5_NT_PRINCIPAL /crypto AES256-SHA1 -setupn /pass '*' /out .\http.keytab
setspn -Q HTTP/config.xx.local
```

Убедитесь, что после команды SPN зарегистрирован только на `tuz`. Передайте `http.keytab` на `config.xx.local` по защищённому административному каналу. Keytab содержит секретный ключ сервиса, поэтому храните его как пароль. [Схема подготовки в PlantUML](kerberos-setup.puml)

### На config.xx.local — установка keytab и сервиса

Используйте [шаблон INI](issuer.ini.example) и [шаблон nginx](nginx.conf.example) из этого каталога. В них уже подставлено имя `config.xx.local`. Для обновления установленного сервиса скопируйте `kerberos/kerberos_issuer.py` и `issuer_common.py` в `/opt/kubeconfig-kerberos/` и перезапустите `kubeconfig-kerberos`. Проверьте строку `Kubeconfig issuer (kerberos) v1.4.0 started` в `journalctl -u kubeconfig-kerberos`.

Для новой установки нужны Python 3.8 с `venv`, OpenSSL, systemd, nginx и MIT Kerberos. Python-пакеты указаны в [requirements.txt](requirements.txt). Для сборки `gssapi` из исходников нужны компилятор C, заголовки Python 3.8 и пакет разработки MIT Kerberos с `krb5-config`. В Debian-подобных системах это обычно `build-essential`, `python3.8-dev` и `libkrb5-dev`. [Версия python-gssapi для Python 3.8](https://pypi.org/project/gssapi/1.9.0/)

Команды установки выполняются от root из корня репозитория на `config.xx.local`. Команды `install` для INI и nginx предназначены для первичной установки. На работающем сервере отредактируйте действующие файлы.

```bash
getent group kubeconfig-kerberos-web >/dev/null || groupadd --system kubeconfig-kerberos-web
id kubeconfig >/dev/null 2>&1 || useradd --system --gid kubeconfig-kerberos-web --no-create-home --shell /sbin/nologin kubeconfig

install -d -m 0755 /opt/kubeconfig-kerberos /etc/kubeconfig-kerberos
install -d -o kubeconfig -g kubeconfig-kerberos-web -m 0700 /opt/kubeconfig-kerberos/state
install -m 0644 issuer_common.py kerberos/kerberos_issuer.py /opt/kubeconfig-kerberos/
python3.8 -m venv /opt/kubeconfig-kerberos/venv
/opt/kubeconfig-kerberos/venv/bin/python -m pip install -r kerberos/requirements.txt

install -o kubeconfig -m 0400 kerberos/issuer.ini.example /etc/kubeconfig-kerberos/issuer.ini
install -o kubeconfig -m 0400 http.keytab /etc/kubeconfig-kerberos/http.keytab
install -m 0644 kerberos/kubeconfig-kerberos.service /etc/systemd/system/
install -m 0644 kerberos/nginx.conf.example /etc/nginx/conf.d/kubeconfig-kerberos.conf
```

Проверьте, что keytab содержит запись `HTTP/config.xx.local@XX.LOCAL` и тип шифрования, согласованный с AD.

```bash
sudo -u kubeconfig klist -k -e /etc/kubeconfig-kerberos/http.keytab
```

В `/etc/kubeconfig-kerberos/issuer.ini` проверьте параметры ниже. Сохраните параметры SQLite и сроков из шаблона. В секции `[kubernetes]` укажите фактический URL API и пути к CA и ключу. [Описание параметров Kubernetes](../userpass/README.md#настройка)

```ini
[web]
origin = https://config.xx.local

[kerberos]
realm = XX.LOCAL
keytab = /etc/kubeconfig-kerberos/http.keytab
database = /opt/kubeconfig-kerberos/state/exchanges.sqlite3
request_seconds = 300
code_seconds = 60

[principals]
ivanov@XX.LOCAL = ivanov
```

Python запускается от локального пользователя `kubeconfig`. Файл SQLite создаётся в `state/` рядом с развёрнутым кодом. Владелец каталога — `kubeconfig`, режим — `0700`. Директива `ReadWritePaths=` открывает запись в этот каталог при `ProtectSystem=strict`. Исходники и виртуальное окружение оставьте во владении root. [Права записи в systemd](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#ReadWritePaths=)

Если сервис уже работает с базой в `/run`, создайте `state/` командой из инструкции, измените `database` в установленном INI и обновите unit. Затем выполните `systemctl daemon-reload` и `systemctl restart kubeconfig-kerberos`. Незавершённые запросы из старой базы истекут. Откройте новую форму после переключения.

Сопоставление учитывает регистр. Если Kerberos возвращает имя в другом регистре, укажите слева точное значение подтверждённого principal. Без сопоставления в сертификат попадёт полное имя в верхнем регистре, например `IVANOV@XX.LOCAL`. Backend не меняет RBAC. Имя `tuz` в эту секцию добавлять для проверки билетов не требуется.

### HTTPS от nginx до Python

Установите сертификат сайта `config.xx.local` по путям `ssl_certificate` и `ssl_certificate_key` из шаблона nginx. Для соединения с Python выпустите отдельный серверный сертификат у внутреннего CA. В SAN сертификата укажите `DNS:kubeconfig-backend.config.xx.local`, как в директиве `proxy_ssl_name`. Это имя используется при проверке сертификата. nginx подключается по TCP на `127.0.0.1:8444`, поэтому DNS-запись для этого имени не требуется. [Проверка HTTPS-сервера в nginx](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ssl_verify)

Для запроса сертификата создайте ключ и CSR в закрытом каталоге администратора вне репозитория. Передайте CA только `backend.csr`. Убедитесь, что выданный сертификат содержит запрошенный SAN и подходит для TLS-аутентификации сервера.

```bash
umask 077
openssl req -new -newkey rsa:2048 -nodes \
  -subj '/CN=kubeconfig-backend.config.xx.local' \
  -addext 'subjectAltName=DNS:kubeconfig-backend.config.xx.local' \
  -keyout backend.key -out backend.csr
```

Ниже `backend.fullchain.pem` содержит сертификат Gunicorn первым и затем промежуточные сертификаты CA, если они есть. `backend-ca.pem` содержит доверенный корневой сертификат внутреннего CA. Команды выполняются от root. Ключ CA остаётся у администратора PKI.

```bash
mkdir -p /etc/nginx/tls
install -m 0644 backend.fullchain.pem /etc/kubeconfig-kerberos/backend.fullchain.pem
install -o kubeconfig -m 0400 backend.key /etc/kubeconfig-kerberos/backend.key
install -m 0644 backend-ca.pem /etc/nginx/tls/kubeconfig-kerberos-backend-ca.pem
```

Gunicorn читает сертификат и ключ из параметров `--certfile` и `--keyfile` в unit. nginx проверяет доверие к CA и имя сертификата для `/` и `/token`. При смене порта измените `--bind` в unit и адрес upstream в nginx. [Параметры TLS Gunicorn](https://docs.gunicorn.org/en/23.0.0/settings.html#certfile)

При обновлении действующей установки сначала разместите сертификаты и обновите unit и конфигурацию nginx. Затем примените обе конфигурации в одном окне обслуживания, поскольку оба компонента переходят на TCP.

```bash
nginx -t
systemctl daemon-reload
systemctl enable kubeconfig-kerberos
systemctl restart kubeconfig-kerberos
systemctl restart nginx
```

Проверить HTTPS к Gunicorn напрямую можно на `config.xx.local`. Команда проверяет сертификат и запрашивает страницу формы.

```bash
curl --fail --noproxy '*' --resolve kubeconfig-backend.config.xx.local:8444:127.0.0.1 \
  --cacert /etc/nginx/tls/kubeconfig-kerberos-backend-ca.pem \
  https://kubeconfig-backend.config.xx.local:8444/
```

После изменения INI, замены keytab или сертификата Gunicorn выполните `systemctl restart kubeconfig-kerberos`. При замене keytab проверьте вход со свежим Kerberos-билетом. Если изменился доверенный CA для Gunicorn, проверьте nginx командой `nginx -t` и перечитайте его конфигурацию.

## Как Python использует tuz и проверяет код

1. **На `POST /token` Python проверяет билет.** Windows получает от `dc1.xx.local` билет для `HTTP/config.xx.local`. AD шифрует сервисную часть билета ключом учётной записи `tuz`, которой принадлежит этот SPN. nginx передаёт заголовок `Authorization: Negotiate ...` по HTTPS по TCP на `127.0.0.1:8444`. Python вызывает MIT GSSAPI с keytab и получает из проверенного контекста имя клиента `ivanov@XX.LOCAL`. Проверка выполняется по сервисному ключу на `config.xx.local`, без входа под `tuz` на контроллере домена. [HTTP Negotiate](https://datatracker.ietf.org/doc/html/rfc4559)
2. **На том же запросе Python создаёт код для браузера.** Он сохраняет в SQLite хеш случайного кода, срок его действия и подтверждённое имя `ivanov`, сопоставленное с principal из билета. Терминал получает код в открытом виде по HTTPS.
3. **На `POST /` Python проверяет код.** Он сверяет источник запроса `Origin`, cookie исходной формы, хеш кода и срок действия. Успешная проверка атомарно погашает запрос. Для этой проверки используется запись SQLite. Ключ `tuz` уже выполнил свою роль при проверке билета. Затем Python подписывает клиентский сертификат ключом **CA Kubernetes** и возвращает kubeconfig.

## Если что-то не работает

| Симптом | Что проверить |
| --- | --- |
| `klist get HTTP/config.xx.local` не работает на rd02 | Выполните `whoami /upn` и `klist tgt` в RDP-сессии Иванова. Проверьте доступ этой сессии к KDC, DNS и наличие правильного SPN. Некоторые режимы RDP влияют на доступность доменных билетов в удалённой сессии. |
| `curl.exe` завершился с HTTP 401 | Первоначальный ответ `401 Negotiate` — штатная часть обмена, которую curl обрабатывает автоматически. Если команда завершилась ошибкой, проверьте SSPI/SPNEGO, билет для `HTTP/config.xx.local`, principal и версию ключа в keytab, а также журнал сервиса на `config.xx.local`. |
| Endpoint `/token` вернул 403 | Запускайте команду в терминале. Проверьте realm `XX.LOCAL` и допустимость имени для сертификата. |
| Endpoint `/token` вернул 409 или форма отвергла код | Откройте новую форму, выполните её команду и вставьте код в ту же вкладку до истечения срока. Старая форма или использованный код сертификат не выдадут. |
| nginx возвращает 502 | Проверьте запуск Gunicorn, порт TCP 8444, наличие файлов TLS и журнал nginx. Для ошибок проверки сертификата сверяйте SAN с `proxy_ssl_name` и цепочку с `proxy_ssl_trusted_certificate`. |
| Сервис не запускается или возвращает 503 | Выполните `journalctl -u kubeconfig-kerberos` на `config.xx.local`. Проверьте доступ пользователя `kubeconfig` к keytab, SQLite и ключу CA. |

После установки проверьте повторное использование кода и ввод кода в другом профиле браузера. Оба запроса должны быть отклонены. Включайте в журналы только сведения, нужные для диагностики, без `Authorization`, cookie и тел запросов.

### Работа по HTTP

Kerberos-клиент получает билет у контроллера домена по протоколу Kerberos. Python проверяет его локально по keytab. Здесь нет LDAP-подключения и настройки TLS для AD.

- **nginx → Python.** Уберите параметры `--certfile` и `--keyfile` из `ExecStart` Gunicorn, сохранив `--bind 127.0.0.1:8444`. В nginx замените `https://` на `http://` в обеих директивах `proxy_pass` для `/` и `/token` и уберите директивы `proxy_ssl_*`.
- **Браузер и curl → nginx.** Замените `listen 443 ssl;` на `listen 80;`, уберите директивы `ssl_*` и заголовок Strict-Transport-Security. Установите `[web] origin = http://config.xx.local` с фактическим адресом. Форма автоматически сформирует команду curl с HTTP. Имя SPN остаётся `HTTP/config.xx.local`. Билет приложения, код, cookie и выданный закрытый ключ проходят через HTTP. Используйте этот режим на изолированном тестовом стенде.

Проверьте конфигурацию командой `nginx -t`. При изменении unit выполните `systemctl daemon-reload`. Перезапустите `kubeconfig-kerberos` и перечитайте конфигурацию nginx. Для прямой проверки HTTP-бэкенда выполните `curl --fail http://127.0.0.1:8444/`.

По умолчанию клиентский сертификат выпускается на 365 дней. Срок задаётся параметром `[kubernetes] certificate_days`. При выпуске сервис не сравнивает его с оставшимся сроком CA. Если CA истечёт раньше, Kubernetes может перестать принимать клиентский сертификат раньше указанной в нём даты.
