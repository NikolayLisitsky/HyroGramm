# HyroGramm 1.0.0

Учебный защищённый мессенджер на C++20 и Qt 6. Курсовой проект по основам криптографии (МАИ, 2026–2027), вариант №6 — **Camellia + RC6**, задание на оценку «отлично».

## Возможности

- Собственные Camellia, RC6, DH (ffdhe3072), SHA-256, HMAC, HKDF и PBKDF2. Семь режимов ECB, CBC, PCBC, CFB, OFB, CTR, Random Delta и четыре набивки Zeros, ANSI X9.23, PKCS7, ISO 10126.
- Регистрация, авторизация, контакты, заявки, секретные комнаты. Один аккаунт — одна активная сессия (heartbeat, lease 90 секунд).
- Обмен текстом, изображениями и файлами до 50 МиБ, подписи к вложениям; текст и подписи до 128 КиБ в UTF-8.
- Серверный REST API, RabbitMQ с producer и consumer на сервере, передача фрагментов шифротекста.
- Фоновая обработка файлов, параллельная обработка независимых блоков, прогресс и отмена длительных операций.
- Локальная зашифрованная история SQLite отдельно для каждого аккаунта.
- Локальная демонстрация несколькими независимыми клиентами. Tailscale — дополнительная возможность.

## Архитектура

Клиенты взаимодействуют с сервером по HTTP REST. Сервер хранит аккаунты, контакты и комнаты в PostgreSQL и пересылает фрагменты шифротекста через RabbitMQ. Каждый клиент вычисляет сеансовые ключи самостоятельно; сервер не получает приватные DH-ключи или открытый текст переписки. После ACK получателя сервер удаляет управляемую копию фрагмента из буфера и подтверждает сообщение брокеру.

| Путь | Назначение |
|---|---|
| `crypto/` | Шифры, режимы, набивки, DH, KDF, защищённые пакеты |
| `client/` | Qt Widgets, HTTP-клиент, криптография чата, вложения, SQLite |
| `server/` | REST API, PostgreSQL, сессии, RabbitMQ, SQL-схемы |
| `tests/` | Автоматические тесты криптографического ядра |
| `tools/` | Демонстрационные программы |
| `scripts/` | PowerShell smoke-тесты и упаковка клиента |
| `docs/` | Архитектура, протоколы, описание этапов |
| `CMakeLists.txt` | Сборка, версия и регистрация тестов |

## Сборка (Windows / MSYS2 UCRT64)

Необходимы CMake ≥ 3.24, компилятор C++20, Qt ≥ 6.8 (Core, Widgets, Network, HttpServer, WebSockets, Sql, Concurrent), Boost.Multiprecision, AMQP-CPP, PostgreSQL и RabbitMQ с совместимым Erlang/OTP. Драйверы Qt QPSQL и QSQLITE должны быть доступны. Используйте компоненты MSYS2 UCRT64.

```powershell
cd C:\HyroGramm
$env:Path = "C:\msys64\ucrt64\bin;$env:Path"
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_PREFIX_PATH="C:/msys64/ucrt64" -DHYROGRAMM_BUILD_APPS=ON -DHYROGRAMM_ENABLE_RABBITMQ=ON -DHYROGRAMM_BUILD_TESTS=ON -DBUILD_TESTING=ON
cmake --build build -j 8
ctest --test-dir build --output-on-failure
```

При существующем `build` сохраняйте его генератор. Перед пересборкой закройте сервер и клиенты. При полном наборе компонентов ожидаются 16 тестов CTest и оба EXE. Для проверки только ядра используйте отдельный каталог сборки с `-DHYROGRAMM_BUILD_APPS=OFF` (7 тестов).

## Настройка и запуск

Запустите PostgreSQL и RabbitMQ. Для новой установки см. [PostgreSQL](docs/09_postgresql_auth.md) и [RabbitMQ](docs/12_rabbitmq.md). Не пересоздавайте существующую БД. SQL-схемы копируются при сборке и применяются сервером при запуске.

В PowerShell сервера задайте параметры существующей установки. Следующие имена — примеры, замените их своими при необходимости:

```powershell
$env:HYRO_DB_HOST = '127.0.0.1'
$env:HYRO_DB_PORT = '5432'
$env:HYRO_DB_NAME = 'hyrogramm'
$env:HYRO_DB_USER = 'hyrogramm_app'
$env:HYRO_DB_PASSWORD = (Get-Credential -UserName $env:HYRO_DB_USER -Message 'PostgreSQL').GetNetworkCredential().Password
$env:HYRO_AMQP_HOST = '127.0.0.1'
$env:HYRO_AMQP_PORT = '5672'
$env:HYRO_AMQP_VHOST = '/'
$env:HYRO_AMQP_USER = 'hyro_broker'
$env:HYRO_AMQP_PASSWORD = (Get-Credential -UserName $env:HYRO_AMQP_USER -Message 'RabbitMQ').GetNetworkCredential().Password
Remove-Item Env:HYRO_API_BIND_IP -ErrorAction SilentlyContinue
.\build\HyroGrammServer.exe
```

В отдельном PowerShell из корня проекта:

```powershell
$env:Path = "C:\msys64\ucrt64\bin;$env:Path"
Invoke-RestMethod http://127.0.0.1:8080/health
$env:HYRO_SERVER_URL = 'http://127.0.0.1:8080'
1..2 | ForEach-Object { Start-Process .\build\HyroGrammClient.exe }
```

`/health` должен вернуть `version: 1.0.0`, `status: ok`. Войдите под разными аккаунтами. Клиентам не нужны пароли серверных служб. Не публикуйте реальные пароли, локальные БД и сборки в Git.

## Тестирование

```powershell
ctest --test-dir build --output-on-failure
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\crypto_dependency_audit.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\session14_smoke.ps1 -TestExpiry
```

Smoke-тест авторизации требует работающего сервера и создаёт тестовые аккаунты. Дополнительные проверки: `security13_smoke.ps1`, `contact_restore_smoke.ps1`, `attachments_transport_smoke.ps1`. Проверка файлов — сравнение SHA-256 оригинала и сохранённого файла (`Get-FileHash -Algorithm SHA256`). Проверка очередей — `rabbitmqctl list_queues name messages_ready messages_unacknowledged messages` для используемого vhost.

Результаты пользователя до релизного патча: 118/119 первичных ручных проверок (ошибка повторной авторизации исправлена в Stage 14), 56/56 криптографических комбинаций, 29/29 регрессионных проверок, session smoke ALL PASS, восемь пустых очередей RabbitMQ, четыре клиента в двух независимых чатах. Эти результаты не заменяют новый CTest и smoke после обновления версии.

## Ограничения

- Учебный проект, не промышленный мессенджер. Автоматический DH не аутентифицирует собеседника и не защищает сам по себе от активной MITM-атаки; DH-код можно сравнить независимо.
- HTTP API используется локально или в частной сети Tailscale. Не открывайте API, PostgreSQL и RabbitMQ в публичный интернет. ECB и другие режимы включены по учебному ТЗ.
- История SQLite локальна и не синхронизируется между устройствами. Для чтения нужен исходный пароль; смена ключа истории не реализована. DH-ключи не записываются на диск, старые незавершённые пакеты могут быть недоступны после перезапуска.
- Publisher confirms подтверждают публикацию, а не доставку или прочтение собеседником. Повторная доставка возможна; предусмотрены идентификаторы пакетов и фрагментов. Статус доставки отправителю не отслеживается.
- Прогресс и отмена рассчитаны на длительные операции. Короткий исходящий текст шифруется синхронно. Зависимые блоки обрабатываются последовательно там, где необходимо.
- Передача через DERP может быть медленной; оптимизация VPN не входит в основной сценарий защиты.

## Документация

- [Структура проекта](docs/30_project_structure.md)
- [Stage 14: сессии, многопоточность, ACK](docs/29_stage14_final_fix.md)
- [Релиз 1.0.0](docs/31_release_1_0_0.md)
- [Tailscale](docs/28_stage13_5_tailscale_honor_server.md) — историческая инструкция для 0.7.2.

Ранние документы сохраняют историю разработки. Для актуального состояния приоритет имеют README и последние этапы. Пояснительная записка оформляется отдельно.
