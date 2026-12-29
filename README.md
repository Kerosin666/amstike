# AMstike

**AMstike** — неофициальная доработка полу-джейлбрейка для **iOS 27** на чипах **A14 Bionic** (iPhone 12 / 12 mini / 12 Pro / 12 Pro Max, iPad Air 4 и др. устройства с A14).

Проект доработан под A14 и переведён на русский язык. Автор: **@ggfpbro(tg)**.

## Что это

- Полу-джейлбрейк: Terminus даёт чтение/запись памяти ядра в текущей сессии.
- Слой твиков SpringBoard: SBCustomizer, NiceBar Lite, Axon Lite, Gravity Lite, SnowBoard Lite, LiveWP, QuickLoader, RepoTweaks, Powercuff, Drag Coefficient, Home Layout Extras и др.
- Сессионный rootless bootstrap (`/var/jb`, Procursus, `apt`/`Sileo`) до перезагрузки/убийства процесса.
- Постоянный джейлбрейк/подпись невозможны: на A12–A14 PPL/SPTM блокируют запись trust-cache.

## Поддерживаемые устройства

| Параметр | Значение |
| --- | --- |
| SoC | **A14 Bionic** (arm64e) |
| Устройства | iPhone 12, iPhone 12 mini, iPhone 12 Pro, iPhone 12 Pro Max; iPad Air (4-го поколения); iPad (10-го поколения) |
| iOS | **27.0 – 27.2.x** (тестировано на 27.0.1, build 24A446) |
| Архитектура | arm64e |

> На других SoC (A12/A13/A15–A18) проект не тестировался и не поддерживается.

## Установка

1. Скачайте `AMstike-2.0.3.ipa` из вкладки **Actions → Build AMstike IPA → последний успешный запуск → Artifacts → AMstike-IPA**.
2. IPA **не подписан** — установите через Sideloadly / AltStore / TrollStore-совместимый способ.
3. Запустите приложение, нажмите **Run** для получения доступа к ядру, затем открывайте нужные твики.

## Важно

- Это **не** постоянный джейлбрейк: доступ к ядру и `/var/jb` живут только в рамках сессии (до перезагрузки или завершения процесса).
- Сборка предназначена только для личного использования и тестирования.

## Контакты

- Telegram: **@ggfpbro(tg)**
- GitHub: **Kerosin666**
- Issues: https://github.com/Kerosin666/amstike/issues

## Поддержка проекта

- **USDT (TRC-20):** `TMaGhV9tati7yGYJETphfkq56U36rp9i9i`

## Теги

`ios` `ios27` `iphone` `iphone12` `apple` `a14` `a14-bionic` `arm64e` `jailbreak` `semijailbreak` `tweak` `tweaks` `springboard` `cydia` `sileo` `procursus` `terminus` `trollstore` `amstike` `rootless`
