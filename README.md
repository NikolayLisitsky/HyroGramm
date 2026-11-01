# HyroGramm — этап 1

Курсовой проект по основам криптографии, оценка «отлично», вариант №6: **Camellia + RC6**.

**Состояние:** стартовый каркас, не готовый мессенджер. Ни Camellia, ни RC6, ни Diffie–Hellman, ни брокер RabbitMQ пока не реализованы/не подключены.

## Что находится внутри

- `crypto/`: **исходные файлы без изменений** из переданной лабораторной по DES: `Byte` и `SymmetricContext` (7 режимов + 4 набивки). Это прототип для последующей доработки.
- `tests/crypto_smoke.cpp`: тест режимов/набивок на 16-байтовом блоке. Используемый XOR-класс — **только тестовая заглушка**, не криптоалгоритм мессенджера.
- `server/main.cpp`: минимальный Qt HTTP-сервер с `GET /health` на `127.0.0.1:8080`.
- `client/main.cpp`: минимальный интерфейс Qt Widgets с кнопкой проверки `/health`.
- `docs/`: архитектура, спецификация API, матрица требований и риски безопасности.

## Собрать и проверить криптографическую основу (Qt необязателен)

Windows PowerShell (нужны CMake и GCC MinGW):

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
cmake -S . -B build-qt -G "MinGW Makefiles" -DHYROGRAMM_BUILD_APPS=ON -DCMAKE_PREFIX_PATH="C:/path/to/Qt/6.x.x/mingw_64"
cmake --build build-qt --parallel
```

Если Qt найден, запускаются `HyroGrammServer` и `HyroGrammClient` из каталога сборки. **Сначала сервер**, затем клиент и кнопка «Проверить соединение». Для Windows могут потребоваться DLL Qt в PATH или развёртывание `windeployqt`.

В каркасе сервер намеренно привязан **только к localhost**. Это безопасно для первого теста. Доступ через Tailscale, TLS и сеть разрабатываются на следующих этапах. **Не открывать тестовый HTTP-сервер напрямую в интернет.**

## Важные ограничения

- Перенесённые режимы и набивки ещё не прошли полный security review; тест на круговое преобразование **не равен** проверке криптостойкости.
- В режиме `Zeros` в исходной реализации не сохраняется исходная длина; файл, заканчивающийся нулями, может быть повреждён при дешифровании.
- ISO 10126 в источнике использует `mt19937`; требуется криптостойкий источник случайности.
- В `std::async` есть захват `this`; для отмены/прогресса и управления временем жизни нужна переработка.

Подробнее: `docs/01_architecture.md`, `docs/02_requirements.md`, `docs/03_api.md`, `docs/04_security.md`.
