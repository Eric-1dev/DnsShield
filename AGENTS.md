# AGENTS.md

Памятка для агентов, работающих с этим репозиторием.

## Что это

**DnsShield** — минималистичный Android-блокатор рекламы через DNS.
Нативный Kotlin, без серверной части, без сторонних библиотек кроме
AndroidX/Compose. Принцип: VpnService, в который заведён только
виртуальный DNS, и локальный доменный фильтр на устройстве.

## Архитектура (важно не сломать)

- **В туннель заводится только DNS.** `DnsShieldService` поднимает TUN с
  единственным маршрутом `198.18.0.2/32` (виртуальный DNS) и DNS-сервером
  `198.18.0.2`. Весь остальной трафик приложений идёт напрямую. Если
  менять маршрутизацию — помнить: из-за узкого маршрута вышестоящим DNS
  **не нужен** `protect()`: их сокеты в TUN не попадают и петли не будет.
  `protect()` становится нужен, только если появится маршрут `0.0.0.0/0`.
- **Поток обработки одного запроса:** Ethernet-кадр из TUN →
  `handleFrame` (разбор IPv4/UDP, порт 53) → `DomainFilter.isBlocked` →
  либо `DnsWire.buildBlockedResponse` (0.0.0.0 / ::), либо
  `UpstreamDns.resolve` (серверы сети → ручной → публичные резервы).
  Ответный кадр собирается в `buildEthernetReply` с пересчётом
  контрольных сумм IPv4 и UDP.
- **Фильтр — только хэши.** `DomainFilter` хранит отсортированный массив
  FNV-64 хэшей доменов (~1 МБ на 100 тыс. правил), проверка — один проход
  справа налево с `binarySearch`. Не вводить строковые множества: память
  на устройстве — ограничение. Формат файла `filter.bin` (магия "DSHF",
  версия, builtAt, два массива хэшей) менять осторожно: старые файлы
  должны оставаться читаемыми или версионироваться.
- **Парсер списков** (`DomainFilterBuilder`) поддерживает только DNS-
  осмысленные правила: hosts (`0.0.0.0 domain`), Adblock (`||domain^`,
  `@@исключение`, `$badfilter`). Прочее пропускается, а не падает.
- **Фильтр никогда не роняет DNS.** Ошибка фильтра/сетевого запроса =
  пропустить запрос или не ответить; приложение на стороне Android
  повторит само. Fail-open, не fail-closed.
- **Обновление списка** (`FilterStore`) пишется атомарно (tmp +
  rename), скачивается раз в сутки из фонового потока сервиса,
  параллельные сборки исключаются `AtomicBoolean`.

## Стиль кода

- Kotlin без лишних зависимостей; UI — Jetpack Compose (Material3).
- Комментарии — на русском, по существу: почему так, а не иначе
  (особенно про Android-специфику: foreground-сервис, TUN, прошивки ГУ).
- Имена файлов и классов — как в существующих восьми файлах.
- Минимальная поддержка: minSdk 26, compileSdk 34, JVM target 17.
  Новые API проверять на доступность (например, `foregroundServiceType`
  и диалог VPN ведут себя по-разному на кастомных прошивках).

## Сборка и проверка

Локально (портативный тулчейн уже в `.tools/`, в git не попадает):

```powershell
$env:JAVA_HOME = "C:\Work\DnsShield\.tools\jdk17\jdk-17.0.21.1+2"
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
.\gradlew.bat :app:assembleDebug
```

Любое изменение кода проверять сборкой `assembleDebug` — компилятор
ловит все ошибки типов, тестов в проекте нет.

## Релизы

- Workflow `.github/workflows/build.yml`: по тегу `v*` собирает APK и
  создаёт GitHub Release с `DnsShield-<версия>.apk`; workflow_dispatch
  без тега — только артефакт сборки.
- Версия в приложении — `versionName` в `app/build.gradle.kts`; CI
  переопределяет её тегом через `-PversionName`.
- В приложении есть `UpdateChecker`: сверяет тег `/releases/latest` с
  `BuildConfig.VERSION_NAME`. Формат тега — строго `vMAJOR.MINOR.PATCH`.

## Грабли, на которые уже наступали

- В `android.jar` (API 34) у `java.net.DatagramSocket` **нет** `getFd()`
  — не пытаться получать fd сокета напрямую.
- `VpnService.Builder()` в Kotlin — без аргументов.
- На кастомных ГУ (Haval и прочие) системный диалог VPN-подтверждения
  может отсутствовать: в `MainActivity.launchVpnConfirm` три fallback-
  пути (prepare → прямой `com.android.settings/.VpnConfirm` → старт
  сервиса молча). Не выбрасывать эти ветки.
- PowerShell-скрипты в репозитории могут отдавать 404 от Adoptium API —
  использовать `/v3/assets/latest/17/hotspot?...`, а не `/v3/binary/latest`.

## Репозиторий

- GitHub: `Eric-1dev/DnsShield` (публичный), ветка `main`.
- Пуш без интерактива: токен лежит в Git Credential Manager;
  `git push https://x-access-token:<token>@github.com/Eric-1dev/DnsShield.git main`.
- В `.gitignore`: `.tools/`, `.gradle/`, `.kotlin/`, `build/`, `local.properties`.