# HyroGramm — chat keyboard shortcuts (after Stage 12.4)

In the chat message field:

- **Enter** or **Numpad Enter** sends the current text or the staged attachment with its optional caption.
- **Shift+Enter** inserts a newline and does not send.
- The **Отправить** button still sends normally.
- **Ctrl+Enter**, **Alt+Enter**, and **Meta+Enter** are not intercepted by this shortcut; Qt handles them normally.
- Holding Enter does not trigger repeated sends (`QKeyEvent::isAutoRepeat`).
- Sending occurs through the existing enabled Send button, so disabled states, missing active room/contact, and ongoing transfers retain their original guard conditions.

## Installation

Apply the patch archive over the root `C:\HyroGramm`, preserving its directory layout; restart the client after rebuilding:

```powershell
$env:Path = "C:\msys64\ucrt64\bin;$env:Path"
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

## Manual checks

1. Open an active room, type a message, press Enter: exactly one message is sent.
2. Type a line, press Shift+Enter, type another line, then Enter: one two-line message is sent.
3. Stage a file, write a caption, press Enter: the file and caption are sent as one packet.
4. Verify the Send button still works.
5. In an inactive/blocked room or during an active transfer, Enter cannot bypass the existing send restrictions.

Note: These changes only affect the Qt client. No server, database, protocol, or cryptographic code is changed.
