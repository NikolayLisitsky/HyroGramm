# Черновик протокола HyroGramm, версия 0.1

**Это проектное предложение для будущих этапов, не реализованный API.** Пока существует только `GET /health`.

## REST (команды)

| Метод | Маршрут | Назначение |
| --- | --- | --- |
| GET | `/health` | Проверка доступности (реализовано) |
| POST | `/api/v1/auth/register` | Создать аккаунт: login, password |
| POST | `/api/v1/auth/login` | Получить токен сессии |
| POST | `/api/v1/auth/logout` | Завершить сессию |
| GET | `/api/v1/contacts` | Список контактов |
| POST | `/api/v1/contacts/requests` | Отправить запрос |
| GET | `/api/v1/contacts/requests` | Входящие запросы |
| POST | `/api/v1/contacts/requests/{id}/accept` | Принять |
| POST | `/api/v1/contacts/requests/{id}/reject` | Отклонить |
| DELETE | `/api/v1/contacts/{id}` | Удалить контакт |
| POST | `/api/v1/rooms` | Создать секретную комнату (contact, algorithm, mode, padding) |
| GET | `/api/v1/rooms` | Активные комнаты |
| POST | `/api/v1/rooms/{id}/join` | Подключиться к комнате |
| POST | `/api/v1/rooms/{id}/leave` | Отключиться |
| POST | `/api/v1/rooms/{id}/close` | Закрыть комнату |
| POST | `/api/v1/rooms/{id}/disconnect` | Запросить отключение одного/обоих участников с проверкой прав |

## WebSocket (события и передача)

`/api/v1/ws` — аутентифицированный канал (способ передачи токена и обновление сессий проектируем отдельно; не помещать токены в URL query string).

Предполагаемые типы событий:

- `room.invite`, `room.joined`, `room.left`, `room.closed`;
- `key_exchange.offer`, `key_exchange.answer`, `key_exchange.confirm` — только публичные данные и подтверждение;
- `message.fragment` — `room_id`, `message_id`, `chunk_index`, `chunk_count`, `iv`, `ciphertext`, `mac`, `length`, `type`;
- `message.received` — подтверждение клиентом фрагмента;
- `transfer.cancel`, `transfer.failed`.

**Формат сериализации:** JSON для команд/событий, Base64 для бинарных полей в раннем прототипе. Для больших файлов в будущем лучше бинарный формат фрагмента, чтобы исключить накладные расходы Base64.

## Состояния комнаты

`Created -> WaitingForPeer -> KeyExchange -> Active -> Closing -> Closed`; отдельно `Disconnected` для пользователя. Передавать шифротекст можно только из состояния `Active` после подтверждения ключа обеими сторонами.

## Доставка RabbitMQ

1. Клиент A на своей стороне шифрует данные и формирует аутентифицированные фрагменты.
2. Сервер проверяет отправителя, права на комнату, лимиты и помещает **только фрагменты шифротекста** в очередь для B.
3. Серверный consumer получает очередной фрагмент из RabbitMQ и направляет его через WS клиенту B.
4. После прикладного `message.received` от B сервер подтверждает обработку в брокере, а не сохраняет копию фрагмента.
5. При сбое/переподключении нужны idempotency, повторная доставка и TTL/лимиты; ack RabbitMQ — не то же самое, что клиентская доставка.

## Корректность и граничные случаи

- Идентификаторы сообщений UUID; клиент отбросит дубликат id/chunk при повторной доставке.
- Сообщения размером выше лимита разбиваются на фрагменты; metadata включается в проверку подлинности.
- Передача файлов сохраняет исходную длину (важно для Zeros Padding).
- При отмене удаляются частичные временные файлы; подтверждённые в RabbitMQ фрагменты больше не хранятся на сервере.
- Неподтверждённые фрагменты имеют настраиваемый срок хранения. Нельзя обещать удаление до RabbitMQ ack, иначе нарушается надёжность.

## Implemented in stage 5 — PostgreSQL authentication

The server now implements:
- `POST /api/auth/register` (`login`, `password` JSON) → `201` or `409`;
- `POST /api/auth/login` → bearer token (24-hour expiry) or `401`;
- `GET /api/auth/me` with bearer authorization → user summary;
- `POST /api/auth/logout` with bearer authorization → revokes token.

See `docs/09_postgresql_auth.md` for exact commands. These routes are
implemented for localhost-only development. Earlier API plans in this file
are proposals until explicitly marked implemented.

## Stage 6: Contacts (implemented on server)

All endpoints require a valid bearer token. Search: `GET /api/users/search?prefix=al`. Request: `POST /api/contacts/requests` JSON `{"login":"alice"}`. List requests: `GET /api/contacts/requests`. Accept/reject: `POST /api/contacts/requests/{id}/accept` or `/reject`. Cancel outgoing request: `DELETE /api/contacts/requests/{id}`. List contacts: `GET /api/contacts`. Remove: `DELETE /api/contacts/{user_id}`.

See `docs/10_contacts.md` for schemas, error codes, and testing.
