# Stage 16.1 — Release Patch 1.0.0

База: HyroGramm (2).zip + установленный Stage 14 Final Fix. Патч не заменяет Stage 14 и не содержит EXE, DLL, БД или секретов.

Изменения: версия из CMake передаётся серверу и клиенту, `/health` возвращает 1.0.0; имя клиентского приложения и организации остаётся прежним, как и путь SQLite. Уточнён статус публикации RabbitMQ (не подтверждение доставки собеседнику). Два smoke-скрипта теперь ожидают 1.0.0, остальные проверки не изменены. Обновлены README и .gitignore. Криптография, SQL, авторизация, отмена, форматы сообщений и механизмы RabbitMQ не менялись. Синхронная обработка короткого текста сохранена.

## Установка

Сохраните резервную копию исходников. Штатно закройте клиенты, остановите сервер; PostgreSQL и RabbitMQ оставьте работающими. Распакуйте патч в корень C:\HyroGramm с заменой файлов. Не удаляйте build или базы данных.

```powershell
cd C:\HyroGramm
$env:Path = "C:\msys64\ucrt64\bin;$env:Path"
cmake -S . -B build -DHYROGRAMM_BUILD_APPS=ON -DHYROGRAMM_ENABLE_RABBITMQ=ON -DHYROGRAMM_BUILD_TESTS=ON -DBUILD_TESTING=ON
cmake --build build -j 8
ctest --test-dir build --output-on-failure
```

В PowerShell с прежними переменными сервера:

```powershell
Remove-Item Env:HYRO_API_BIND_IP -ErrorAction SilentlyContinue
.\build\HyroGrammServer.exe
```

В другом окне из корня проекта:

```powershell
Invoke-RestMethod http://127.0.0.1:8080/health
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\crypto_dependency_audit.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\session14_smoke.ps1 -TestExpiry
$env:HYRO_SERVER_URL = 'http://127.0.0.1:8080'
1..2 | ForEach-Object { Start-Process .\build\HyroGrammClient.exe }
```

Критерии: 16/16 CTest PASS, /health 1.0.0, аудит зависимостей PASS, session smoke ALL PASS, два аккаунта обмениваются текстом и файлом, корректное уведомление о публикации. Дополнительно запустить security13_smoke и contact_restore_smoke (создают новые аккаунты). Проверить очереди после доставки.

Перед GitHub проверить git status --short и git ls-files на отслеживаемые сборки, БД и секреты. .gitignore не очищает историю Git. Не выполнять массовое удаление или публикацию до проверки. Старый dist не обновляется этим патчем; при необходимости пересобрать отдельно. Пояснительная записка и защита — отдельные этапы.
