## Актуальное обновление 9.1 — жизненный цикл комнат (ноябрь 2026)

Разрешено несколько открытых комнат для одних и тех же контактов.
После «Покинуть» можно снова нажать «Присоединиться».
Смена участника или его сессии приводит к ротации временных DH-ключей у обоих клиентов.
SQL-миграция запускается автоматически при старте сервера, существующие комнаты сохраняются.
Проверка: `scripts/rooms_smoke.ps1`, `scripts/rooms_multi_rejoin_smoke.ps1` и CTest.
Подробности: [docs/14_room_lifecycle.md](docs/14_room_lifecycle.md).

> Не использовать для реальных секретов до аутентификации DH и TLS.

---

# HyroGramm — этап 7: секретные комнаты

Курсовой проект по основам криптографии, оценка «отлично», вариант №6: **Camellia + RC6**.

**Состояние:** Camellia и RC6 протестированы (ключи 128/192/256 бит). Реализован локальный модуль Диффи — Хеллмана с HKDF-SHA256. Сервер теперь реализует регистрацию, вход и сессии через PostgreSQL. Реализованы серверные заявки и контакты. RabbitMQ и полноценный мессенджер ещё не реализованы. Серверное REST API уже ретранслирует публичные DH-значения, но не обеспечивает аутентификацию самого обмена.

## Что находится внутри

- `crypto/`: перенесённые `Byte` и `SymmetricContext` (7 режимов + 4 набивки), плюс **собственные Camellia и RC6** (`Camellia.*`, `RC6.*`). Старые режимы/набивки потребуют аудита.
- `crypto/`: `DiffieHellman.*` (ffdhe3072, RFC 7919) и `KeyDerivation.*` (SHA-256/HMAC/HKDF-SHA256).
- `tests/crypto_smoke.cpp`: базовая проверка режимов с тестовой XOR-заглушкой.
- `tests/camellia_tests.cpp`: проверка Camellia (RFC 3713, OpenSSL-векторы, случайные блоки, интеграция с режимами).
- `tests/diffie_hellman_tests.cpp`: RFC 5869, независимые векторы ffdhe3072, обмен сеансовыми ключами и негативные тесты.
- `tests/rc6_tests.cpp`: 6 официальных векторов RC6, 3000 проверок и интеграция с режимами.
- `tools/camellia_demo.cpp`, `tools/rc6_demo.cpp`, `tools/diffie_hellman_demo.cpp`: демонстрации Camellia и RC6.
- `server/main.cpp`: Qt HTTP-сервер с `GET /health` и API регистрации/входа на `127.0.0.1:8080`.
- `client/main.cpp`: минимальный интерфейс Qt Widgets с кнопкой проверки `/health`.
- `docs/`: архитектура, спецификация API, матрица требований и риски безопасности.

## Собрать и проверить криптографическую основу (Qt необязателен)

Windows PowerShell (нужны CMake, GCC MinGW и заголовки Boost.Multiprecision; установите в MSYS2 UCRT64 командой `pacman -S --needed mingw-w64-ucrt-x86_64-boost`):

```powershell
cmake -S . -B build -G "MinGW Makefiles" -DHYROGRAMM_BUILD_APPS=OFF
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Для GCC/Linux:

```bash
cmake -S . -B build -DHYROGRAMM_BUILD_APPS=OFF
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

## Собрать графические приложения (с установленным Qt 6.4+)

Установить Qt 6 с модулями **Core, Network, Widgets, HttpServer, WebSockets, Sql** и подходящим для вашей сборки компилятором. Qt и C++ компилятор должны быть из совместимых комплектов (например, оба MSYS2 UCRT64).

```powershell
cmake -S . -B build -G "MinGW Makefiles" -DHYROGRAMM_BUILD_APPS=ON -DCMAKE_PREFIX_PATH="C:/msys64/ucrt64"
cmake --build build --parallel
```

Если Qt найден, запускаются `HyroGrammServer` и `HyroGrammClient` из каталога сборки. **Сначала сервер**, затем клиент и кнопка «Проверить соединение». Для Windows могут потребоваться DLL Qt в PATH или развёртывание `windeployqt`.

В каркасе сервер намеренно привязан **только к localhost**. Это безопасно для первого теста. Доступ через Tailscale, TLS и сеть разрабатываются на следующих этапах. **Не открывать тестовый HTTP-сервер напрямую в интернет.**

## Важные ограничения

- Перенесённые режимы и набивки ещё не прошли полный security review; тест на круговое преобразование **не равен** проверке криптостойкости.
- В режиме `Zeros` в исходной реализации не сохраняется исходная длина; файл, заканчивающийся нулями, может быть повреждён при дешифровании.
- ISO 10126 в источнике использует `mt19937`; требуется криптостойкий источник случайности.
- В `std::async` есть захват `this`; для отмены/прогресса и управления временем жизни нужна переработка.

Подробнее: `docs/01_architecture.md`, `docs/02_requirements.md`, `docs/03_api.md`, `docs/04_security.md`, `docs/05_camellia.md`, `docs/06_rc6.md`.

## Camellia: запуск тестов и демонстрации

```powershell
ctest --test-dir build --output-on-failure
.\build\hyro_camellia_tests.exe
.\build\hyro_camellia_demo.exe
```

Примечание: Camellia и RC6 пока не интегрированы с сетевыми сообщениями; клиент всё ещё проверяет `/health`. Серверная СУБД — **PostgreSQL 18**, локальная клиентская — **SQLite** (будет добавлена позже).

## RC6: тесты и демонстрация

```powershell
ctest --test-dir build --output-on-failure
.\build\hyro_rc6_tests.exe
.\build\hyro_rc6_demo.exe
```

В `docs/06_rc6.md` приведено описание алгоритма для подготовки к защите.

## Диффи — Хеллман: тесты и демонстрация

```powershell
ctest --test-dir build --output-on-failure
.\build\hyro_diffie_hellman_tests.exe
.\build\hyro_diffie_hellman_demo.exe
```

В случае отсутствия заголовков Boost в UCRT64 CMake выдаст инструкцию установки.
В демонстрации проверяется совпадение сеансового ключа и работа Camellia/RC6;
секретные значения специально не печатаются. Подробности: `docs/07_diffie_hellman.md`.

## Этап 4 — защищённые пакеты сообщений (IV, набивки, HMAC)

Добавлены `SecureRandom` и `SecureMessage`. **Для будущего чата рекомендуется**
`SecureMessage::seal(...)` / `SecureMessage::open(...)` вместо старых необеспеченных MAC
методов `SymmetricEncryptingContext::encrypt/decrypt`. При переносе на Windows
требуется системная `bcrypt` (уже подключена в CMake). Дополнительные пакеты не нужны.

После обычной сборки:

```powershell
ctest --test-dir build --output-on-failure
.\build\hyro_secure_message_demo.exe
```

Ожидается 5/5 CTest; демонстрация проверяет сохранение нулевых байтов в конце данных
и отклонение модифицированного шифротекста для Camellia и RC6. Подробности
протокола и ограничения безопасности — `docs/08_secure_messages.md`.

## Stage 5 — PostgreSQL authentication (new)

HyroGrammServer now supports registration and login backed by PostgreSQL 18,
with **Argon2id** password hashes and short-lived bearer tokens whose hashes
are stored in the database. The existing cryptography and GUI `/health`
button remain intact. For this stage, the server requires a working PostgreSQL
connection and libsodium; it will refuse to start without them.

**Setup and smoke-test instructions:** `docs/09_postgresql_auth.md`.

**Important:** the authentication HTTP API listens on localhost and is not
ready for exposure to the internet. Contact management, chat rooms and
RabbitMQ are not implemented in this stage.

## Этап 6 — контакты (новое)

Добавлены таблица `contact_links`, класс `ContactStore`, серверные маршруты поиска, заявок и контактов. Все действия требуют авторизации. При запуске сервер автоматически создаёт недостающую таблицу.

После сборки и запуска сервера:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\contacts_smoke.ps1
```

Подробности: `docs/10_contacts.md`. Сам клиентский интерфейс контактов пока не реализован.

## Этап 7 — секретные комнаты и DH по сети

Добавлены `secret_rooms` в PostgreSQL, классы `RoomStore` и `RoomSessions`,
новый `/api/rooms` API, временная ретрансляция открытых DH-ключей, правила
подключения/отключения и тесты. Закрытые и сеансовые ключи остаются **на
клиенте**, сервер принимает только публичные DH-значения. Сетевой обмен
пока не защищён криптографической аутентификацией собеседника — см.
`docs/11_secret_rooms.md`.

Для проверки после сборки:

```powershell
ctest --test-dir build --output-on-failure
.\build\hyro_room_crypto_demo.exe
# Сервер должен работать с PostgreSQL в первом терминале:
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\rooms_smoke.ps1
```

Ожидается 8/8 тестов (когда Qt и PostgreSQL настроены) и `ALL PASS` у
HTTP smoke-test. На следующем этапе: RabbitMQ, доставка шифротекста и
обязательная доработка аутентификации обмена ключами.


## Stage 8 — RabbitMQ transport (experimental)

See `docs/12_rabbitmq.md` for installation, environment variables, HTTP
fragment endpoints and limitations. With `HYROGRAMM_ENABLE_RABBITMQ=ON`
this stage requires MSYS2 UCRT64 package `mingw-w64-ucrt-x86_64-amqp-cpp`.

## Stage 9 — Qt client (Windows / localhost)

The desktop Qt Widgets client is now implemented in `client/`. It supports
account registration and login, contact requests, secret rooms, ephemeral DH
key exchange, client-side `SecureMessage` sealing/opening, and RabbitMQ-backed
ciphertext delivery via the existing server HTTP API. Run **two independent**
`HyroGrammClient.exe` processes to test messaging between two accounts.

This is an **educational localhost-only** prototype: there is no authenticated
peer identity, TLS, persistent local history, publisher confirmation, or reliable
crash recovery. Never use it for real secrets.

Full setup, build, and manual verification: [docs/13_qt_client.md](docs/13_qt_client.md).
