# HyroGramm 1.0.0

Учебный мессенджер для личной переписки и передачи файлов. Курсовой проект по основам криптографии, МАИ, вариант № 6.

[Полная документация](docs/DOCS.md) · [REST API](docs/DOCS.md#сервер-и-rest-api) · [Базы данных](docs/DOCS.md#базы-данных-и-аутентификация)

## Возможности

- Регистрация, поиск пользователей и заявки в контакты. У каждого аккаунта один активный сеанс.
- Несколько комнат с одним собеседником. Для каждой комнаты можно выбрать Camellia или RC6, один из семи режимов и один из четырёх вариантов набивки.
- Текст, изображения и файлы до 50 МиБ. Для длинных операций доступны прогресс и отмена. Размер текста или подписи ограничен 128 КиБ в UTF-8.
- Зашифрованная локальная история для каждого аккаунта. Между устройствами история не синхронизируется.

## Как устроен обмен

Клиенты обмениваются открытыми значениями Диффи — Хеллмана через сервер и независимо получают ключ сеанса. Отправитель шифрует сообщение, добавляет HMAC и делит пакет на фрагменты по 48 КиБ. Сервер передаёт их через RabbitMQ. Получатель собирает пакет и проверяет HMAC перед расшифрованием.

| Каталог | Назначение |
|---|---|
| `client/` | Интерфейс Qt Widgets, HTTP-клиент, работа с файлами и SQLite |
| `server/` | REST API, сеансы, контакты, комнаты, PostgreSQL и RabbitMQ |
| `crypto/` | Реализации шифров, режимов, набивок, DH, SHA-256, HMAC, HKDF и PBKDF2 |
| `tests/`, `client/tests/`, `server/tests/` | Автоматические проверки ядра, клиента и сервера |
| `tools/`, `scripts/` | Демонстрационные утилиты, интеграционные проверки и упаковка клиента |

> **Ограничения безопасности.** HTTP API предназначен для локального запуска или частной сети Tailscale. Не открывайте его в интернет. Сам по себе обмен DH не подтверждает личность собеседника. Сверяйте код сеанса по независимому доверенному каналу.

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

Запустите PostgreSQL и RabbitMQ. При первом запуске [подготовьте роль, базу данных и права RabbitMQ](docs/DOCS.md#подготовка-служб). Сервер применит SQL-схемы при старте.

### 1. Сервер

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

### 2. Два клиента на одном компьютере

Откройте второе окно PowerShell в корне проекта и выполните команды ниже.

```powershell
$env:Path = "C:\msys64\ucrt64\bin;$env:Path"
Invoke-RestMethod http://127.0.0.1:8080/health
$env:HYRO_SERVER_URL = 'http://127.0.0.1:8080'
1..2 | ForEach-Object { Start-Process .\build\HyroGrammClient.exe }
```

`/health` должен вернуть `version: 1.0.0`, `status: ok`. Войдите под разными аккаунтами. Клиентам не нужны пароли серверных служб. Не публикуйте реальные пароли, локальные БД и сборки в Git.

## Проверка обмена

1. В первом клиенте найдите второго пользователя и отправьте заявку. Во втором примите её.
2. Создайте комнату, откройте её в обоих клиентах и дождитесь готовности ключей. Сверьте коды сеанса.
3. Отправьте текст и файл. Сохраните вложение во втором клиенте и сравните SHA-256 обеих копий через `Get-FileHash`.

Если нужны дополнительные проверки, откройте [раздел о тестировании](docs/DOCS.md#тестирование). В нём собраны команды для проверки сеансов, криптографических зависимостей и очередей RabbitMQ.
