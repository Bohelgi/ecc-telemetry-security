# ecc-telemetry-security

Тема магістерської дисертації: **«Розробка та впровадження криптографічних
механізмів захисту телеметричних даних у Smart Energy Lab»**.

## Короткий опис

Програма захищає телеметрію на шляху від пристрою до шлюзу. Пристрій і шлюз
узгоджують сеансовий ключ (ECDH P-256, HKDF-SHA256), дані шифруються
AES-256-GCM, а кожне повідомлення підписується ECDSA. Шлюз відхиляє змінені,
повторно надіслані, підроблені повідомлення та незареєстровані пристрої й
показує результат на вебпанелі.

Склад проєкту:

- `device_simulator` - пристрій, що надсилає захищену телеметрію;
- `gateway_verifier` - шлюз перевірки з вебпанеллю;
- `security_demo` - консольна демонстрація захисту;
- `crypto_tests` - автоматичні тести.

## Необхідне програмне забезпечення

| Що | Примітка |
|---|---|
| ОС | Windows 10 або 11, 64-біт |
| Компілятор | Visual Studio 2026, компонент "Desktop development with C++" (містить MSVC і CMake) |
| CMake | 3.16 або новіший |
| Git | для отримання коду |
| Бібліотеки | Mbed TLS 2.28.9 і cpp-httplib 0.58.0, CMake завантажує їх сам |
| База даних | не потрібна |
| Браузер | будь-який сучасний, для вебпанелі |

Інтернет потрібен під час першої збірки (завантаження бібліотек) та для
графіків на вебпанелі (Chart.js).

## Встановлення

Команди виконуються в "Developer PowerShell for VS".

```powershell
git clone https://github.com/2026-TV-51mp/Medvediev_OM.git
cd Medvediev_OM
cmake -S . -B build -G "Visual Studio 18 2026" -A x64
cmake --build build --config Release
.\build\Release\crypto_tests.exe
```

Останній рядок виводу тестів: `ALL TESTS PASSED (0 failures)`.

## Запуск

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\demo_fleet.ps1 -BuildDir .\build\Release
```

Скрипт запускає шлюз і п'ять пристроїв. Вебпанель: http://localhost:6020

Розгорнута на сервері версія:
http://77.47.192.6:5173/telemetry-security-medvediev

На сервері проєкту шлюз працює в Linux (Debian 12), там збирається лише
`gateway_verifier`.

## Документація

- [Інструкція користувача](USER_GUIDE.pdf)
- [Підключення власного пристрою](INTEGRATION.md)
- [Опис тестування](TESTING.md)
