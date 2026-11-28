# HyroGramm — структура проекта и навигация по коду

Основа: HyroGramm (2).zip, с изменениями Stage 14 Final Fix. C++20, Qt 6, PostgreSQL, SQLite, RabbitMQ (AMQP-CPP), CMake. Вариант 6: Camellia + RC6. Приложения клиента и сервера — отдельные процессы, допустимо запустить два клиента на localhost.

## Корневая структура

```text
HyroGramm/
├── CMakeLists.txt             # сборка библиотек, приложений, тестов, копирование SQL
├── README.md                  # описание и инструкции
├── crypto/                    # независимое криптографическое ядро HyroCrypto
│   ├── include/              # интерфейсы и объявления
│   └── src/                  # реализации
├── client/                    # Qt Widgets, REST-клиент, SQLite, шифрование
│   ├── main.cpp               # QApplication и запуск MainWindow
│   ├── include/              # объявления классов
│   ├── src/                  # реализации
│   └── tests/                # тесты клиентских компонентов
├── server/                    # Qt HTTP Server, PostgreSQL, AMQP
│   ├── main.cpp               # запуск и HTTP-маршруты
│   ├── include/              # объявления и протоколы
│   ├── src/                  # реализации
│   ├── sql/                  # миграции PostgreSQL
│   └── tests/                # тесты серверных правил
├── tests/                     # тесты HyroCrypto
├── tools/                     # демонстрационные консольные программы
├── scripts/                   # PowerShell smoke-тесты и упаковка клиента
├── docs/                      # описание архитектуры и этапов
├── build/                     # сгенерированная сборка (не исходный код)
├── dist/                      # переносимые сборки (не исходный код)
└── .vscode/                   # настройки редактора
```

## crypto — библиотека HyroCrypto
Каждому .cpp соответствует одноимённый .h в include/.

| Файл | Назначение |
|---|---|
| Byte | BYTE/INFO/INFO_SPAN, битовые операции, XOR, перестановки, сложение счётчиков big-endian |
| Camellia | Собственная реализация RFC 3713: расписание ключей, раунды, FL/FLINV, whitening; блок 128 бит, ключи 128/192/256 |
| RC6 | Собственная RC6-32/20/b: расширение ключа, 20 раундов, модульная арифметика и циклические сдвиги; блок 128 бит |
| SymmetricContext | Интерфейс SymmetricAlgorithm; семь режимов, четыре padding, обработка массивов и файлов, многопоточность, callback прогресса |
| DiffieHellman | Генерация секретного и публичного DH-ключей, проверка публичных значений, вычисление общего секрета ffdhe3072 |
| KeyDerivation | Функции вывода ключей (HKDF, PBKDF2) и связанные криптографические примитивы — см. точные объявления в заголовке |
| SecureMessage | Формат защищённого сообщения: шифрование, случайный IV, контроль длины, HMAC и проверка целостности |
| SecureRandom | Системный CSPRNG (BCryptGenRandom под Windows, /dev/urandom под Linux); не готовый шифр |

Смотреть `SymmetricContext.cpp`: `ModeProcessor`, `apply_blocks`, `parallel_for_blocks`, `encrypt_aligned_blocks` / `decrypt_aligned_blocks`. При Stage 14 callback не отключает параллелизм. Потокобезопасность требует не вызывать `set_key` одновременно с обработкой блоков на том же объекте.

## client — клиентское приложение

| Файл | Назначение |
|---|---|
| main.cpp | Создание QApplication, основного окна, запуск цикла событий |
| ApiClient | QNetworkAccessManager, GET/POST/DELETE, JSON, Bearer-токен, обработка ошибок и тайм-аутов, проверка адреса сервера |
| MainWindow | Интерфейс входа, контактов, комнат, переписки; асинхронные задачи, прогресс, отмена, логика отправки и приёма |
| ChatCrypto | Привязка HyroCrypto к чату, DH, вывод ключей, проверочный код, шифрование/расшифрование пакетов, фрагментация |
| AttachmentCodec | Кодирование текста/вложений, имя и MIME, размер, бинарные данные; лимит 50 МиБ |
| LocalHistoryStore | SQLite отдельно для каждого аккаунта, локальная защищённая история, вложения и промежуточные зашифрованные фрагменты |

### MainWindow.cpp — карта функций

| Функция | Что показывает на защите |
|---|---|
| buildUi | Создание элементов Qt Widgets и связывание сигналов |
| authenticate / signedIn / logout | Вход, регистрация, открытие истории, завершение сессии |
| heartbeat / closeEvent | Stage 14: продление lease, завершение авторизации при закрытии |
| refreshContacts / refreshRequests / searchUsers | Списки и поиск пользователей |
| sendContactRequest / actOnRequest / removeContact / pollContactEvents | Управление контактами и системными событиями |
| createRoom / openRoom / disconnectRoom / closeRoom | Жизненный цикл секретного чата |
| joinActiveRoom / publishOwnKey / fetchPeerKey / checkSession | DH и проверка состояния комнаты |
| rotateLocalKeys / archiveActiveKey | Смена поколений ключа, обработка предыдущих эпох |
| sendMessage / attachFile / sendSelectedFile | Подготовка текста и вложений, запуск фоновой работы |
| sendNextFragment | Отправка фрагментов, publisher confirm и повтор при временных сетевых ошибках |
| pollFragments / receiveFragment | Получение и сборка частей, сохранение до ACK |
| acknowledge / processAckQueue | Подтверждения серверу после записи в SQLite |
| tryStartReadyPacket | Сборка полного пакета, фоновая проверка HMAC и дешифрование |
| renderMessage / saveAttachmentFromChat | Визуализация сообщения, изображения, сохранение файлов |
| cancelBackgroundJobs / cancelOutboundTransfer / cancelInboundTransfer | Отмена операций (приём может быть приостановлен) |
| discardInboundTransfer / discardUndecryptable | Явное удаление незавершённых/нерасшифрованных пакетов |
| resetRoomState | Смена комнаты, остановка текущих задач и сохранение transient-состояния |

## server — серверное приложение

| Файл | Назначение |
|---|---|
| main.cpp | Создание QCoreApplication, подключение к PostgreSQL/RabbitMQ, миграции, маршруты REST API, авторизация и проверка прав |
| AuthSecurity | Валидация учётных данных, хеширование и проверка паролей, выдача случайных токенов, дайджесты токенов |
| AuthStore | PostgreSQL: аккаунты и токены, выдача/проверка/отзыв/истечение сессий; Stage 14 — уникальная активная сессия и lease |
| ContactStore | Запросы в контакты, подтверждение, отклонение, удаление, события |
| ContactRules.h | Правила и проверки допустимости операций с контактами |
| RoomStore | Метаданные комнат, создание/закрытие, проверка принадлежности и доступности |
| RoomProtocol.h | Структура настроек комнаты, допустимые варианты алгоритма, режима и набивки |
| RoomSessions | Временное состояние DH: токены участников, публичные значения, epoch. Приватные ключи не передаются серверу |
| FragmentProtocol.h | Валидация входных фрагментов и ограничений |
| RabbitRelay | AMQP producer/consumer, подтверждение публикации, очереди, буфер Receipt, ACK, отмена, идемпотентность в ограниченном окне |
| RequestLimiter.h | Ограничение частоты запросов регистрации и авторизации |

### SQL
- `001_auth.sql`: users, auth_sessions, индексы (Stage 14 — lease_until, уникальный индекс по user_id).
- `002_contacts.sql`: contact_links.
- `003_rooms.sql`: secret_rooms и индексы.
- `004_contact_events.sql`: contact_events.
- `cancelled_fragments` создаётся в `server/main.cpp`, хранит метаданные отменённых пакетов, не содержимое сообщений.

## Тесты и инструменты
- `tests/`: crypto_smoke (режимы и padding), camellia_tests, rc6_tests, diffie_hellman_tests, secure_message_tests, password_kdf_tests, parallel_progress_tests (Stage 14).
- `server/tests/`: auth_security_tests, request_limiter_tests, contact_rules_tests, room_rules_tests, fragment_protocol_tests.
- `client/tests/`: chat_crypto_tests, local_history_tests, attachment_tests, network_endpoint_tests.
- `tools/`: camellia_demo, rc6_demo, diffie_hellman_demo, secure_message_demo, room_crypto_demo, room_public_keygen — консольные демонстрации и генерация открытых значений DH для smoke-тестов.
- `scripts/`: auth_smoke, session14_smoke, contacts_smoke, contact_restore_smoke, rooms_smoke, rooms_multi_rejoin_smoke, rabbitmq_smoke, attachments_transport_smoke, background_delivery_smoke, security13_smoke — проверка HTTP и взаимодействия; crypto_dependency_audit — аудит зависимостей; tailscale13_5_smoke и package_client13_5 — VPN/упаковка.
- `docs/01`–`28`: документация предыдущих этапов, `29_stage14_final_fix.md`: установка и регрессионные проверки, `30_project_structure.md`: эта карта.

## Путь сообщения (для защиты)
1. Клиент регистрируется/входит через REST, сервер сверяет хеш пароля и выдаёт токен. PostgreSQL хранит дайджест токена, не исходный токен.
2. Клиенты вступают в секретный чат, обмениваются открытыми DH-значениями через RoomSessions. Общий секрет и ключи вычисляются локально.
3. MainWindow → ChatCrypto → SecureMessage → SymmetricContext → Camellia/RC6: шифрование данных, IV, контроль целостности, формат пакета.
4. ChatCrypto делит пакет на фрагменты, ApiClient отправляет JSON, RabbitRelay публикует в очередь RabbitMQ с publisher confirms.
5. Серверный consumer получает фрагменты; клиент-получатель запрашивает их по REST. После записи части в локальную SQLite отправляет ACK. RabbitRelay удаляет контролируемую копию из буфера и подтверждает брокеру.
6. Получатель собирает пакет, проверяет HMAC, дешифрует, сохраняет сообщение/вложение и отображает результат.

## Ограничения, которые нужно уметь объяснить
DH без проверки личности не защищает от активной MITM-атаки. ECB включён ради ТЗ и не рекомендуется для реальных конфиденциальных данных. HTTP используется на localhost или внутри Tailscale, а не как открытый HTTP-сервис в интернете. История не синхронизируется между компьютерами; лимит вложения 50 МиБ. Параллелизм включён там, где блоки независимы в данной реализации; последовательные режимы сохраняют порядок. Повторная доставка RabbitMQ допускается, дубликаты обрабатываются по идентификаторам. Патч не превращает проект в промышленно сертифицированный мессенджер.
