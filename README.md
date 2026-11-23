# HyroGramm — защищённый учебный мессенджер (C++20 / Qt 6)

Курсовой проект по основам криптографии на оценку «отлично», вариант №6: **Camellia + RC6**.

## Состояние на этапе 12.3 (ноябрь 2026)

- Собственные реализации Camellia и RC6, Диффи — Хеллман ffdhe3072, HMAC/HKDF и пакетное шифрование.
- PostgreSQL: пользователи, авторизация (собственный PBKDF2-HMAC-SHA256), контакты и секретные комнаты.
- Qt HTTP-сервер + RabbitMQ (producer/consumer на сервере), доставка фрагментов шифротекста.
- Qt-клиент: регистрация и вход, контакты, выбор комнат и криптопараметров, обмен текстом.
- **Этап 10:** локальная SQLite-история сообщений отдельно для каждого аккаунта и комнаты, зашифрованная собственной Camellia-CTR и защищённая HMAC-SHA256; восстановление истории после перезапуска. Отдельная команда **«Отключиться»** доступна по правому клику на комнате; она не закрывает комнату для второго участника.

**Этап 12.3:** готовые криптобиблиотеки для шифрования/хеширования удалены; в авторизации и SQLite используются собственные PBKDF2-HMAC-SHA256 и Camellia-CTR + HMAC-SHA256. Старые данные с Argon2id / secretbox несовместимы.

Текущее содержимое проекта **не является аудитированным безопасным мессенджером**: обмен DH-публичными ключами не аутентифицирован, обмен клиент-сервер привязан к `localhost`, а восстановление ключей для старых пакетов после перезапуска пока не реализовано. Сеансовые DH-ключи на диск не записываются.

## Структура

- `crypto/` — самостоятельные симметричные шифры, режимы/набивки, DH и защищённые пакеты.
- `server/` — REST API, PostgreSQL и RabbitMQ.
- `client/` — Qt Widgets клиент, криптография чатов, зашифрованная SQLite-история.
- `scripts/` — PowerShell-интеграционные тесты.
- `docs/` — описание этапов, протокола и ограничений.

## Windows / MSYS2 UCRT64

В системе должны быть PostgreSQL 18, RabbitMQ, MSYS2 UCRT64 с GCC, CMake, Qt6 (Core, Widgets, Network, HttpServer, WebSockets, Sql), Boost и AMQP-CPP. Компонент `QSQLITE` должен быть доступен через Qt SQL drivers.

```powershell
cd C:\HyroGramm
$env:Path = "C:\msys64\ucrt64\bin;$env:Path"
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_PREFIX_PATH="C:/msys64/ucrt64" -DHYROGRAMM_BUILD_APPS=ON -DHYROGRAMM_ENABLE_RABBITMQ=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Сервер запускается отдельно, с `HYRO_DB_PASSWORD` и настройками `HYRO_AMQP_*`, как в предыдущих этапах. Клиентам пароль БД и настройки RabbitMQ не нужны:

```powershell
.\build\HyroGrammClient.exe
```

Запускайте два отдельных клиента для проверки разных аккаунтов. Перед пересборкой остановите соответствующие `.exe`.

## Проверка этапа 10

Вызов `ctest` на Windows с Qt должен включать **HyroLocalHistoryTest**. Также вручную проверьте: два аккаунта, два чата, сообщения в обе стороны, выход из приложения и повторный вход, возврат истории, контекстную команду «Отключиться» и повторный вход по клику на комнату.

Локальная база шифруется отдельным ключом на основе пароля пользователя. При смене пароля локальная история не будет доступна, пока не реализована смена ключа шифрования. Не удаляйте файл базы и сохраните исходный пароль. Ранее существовавшая только в оперативной памяти история автоматически не мигрирует.

**Подробная инструкция, формат и ограничения:** [docs/18_sqlite_history.md](docs/18_sqlite_history.md).

## Известные оставшиеся задачи по ТЗ

- Передача файлов и изображений с их корректным отображением и сохранением.
- Многопоточность, ProgressBar, отмена операций и устойчивость при сбоях.
- Аутентификация DH, гарантии доставки, восстановление отложенных пакетов после перезапуска, финальное регрессионное тестирование.
- Пояснительная записка и защита.

Python не используется для самого приложения. Запуск через Python не требуется.


## Stage 11 — files and images

Qt clients can send and receive encrypted file attachments (8 MiB maximum), show
image previews, and export received files. SQLite saves attachments encrypted
per account. See [docs/19_file_attachments.md](docs/19_file_attachments.md).


## Stage 12 — Background file transfers

Encrypted attachments now use QtConcurrent workers for file read, Camellia/RC6
encryption and decryption, plus progress bars and cooperative cancellation.
See [Stage 12 guide](docs/22_stage12_async_progress_cancel.md) for build,
testing, cancellation guarantees and outstanding limitations.


## Stage 12.2: cancellation and fragment staging

See `docs/23_stage12_2_durable_chunks_cancel.md` and `STAGE12_2_INSTALL.txt`.


## Stage 12.4 — Contacts can be removed and readded

A contact can be removed from the Contacts tab after explicit confirmation.
Both participants lose access to all shared rooms until a new contact request
is accepted. The rooms are kept (same IDs), and locally encrypted message
histories remain readable throughout. Removal and acceptance appear as
server-origin system notifications in each existing conversation, saved to
local SQLite so they survive application restarts.

After building and starting server 0.6.3, run
`powershell -ExecutionPolicy Bypass -File .\scripts\contact_restore_smoke.ps1`.
See `docs/25_stage12_4_contacts_restore.md`.


## Stage 13.5 — Tailscale network (0.7.2)

HONOR runs server/PostgreSQL/RabbitMQ; the second Windows PC runs a portable client.
Server binds to localhost by default; set `HYRO_API_BIND_IP` to the HONOR Tailscale IPv4
for an additional interface listener. On second PC set `HYRO_SERVER_URL` to
`http://<HONOR-TS-IP>:8080`. Do **not** bind to 0.0.0.0 or allow public internet access.
Create the portable client with `scripts/package_client13_5.ps1`.
See `docs/28_stage13_5_tailscale_honor_server.md`.
