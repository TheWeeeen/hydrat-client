# hydrat-client

Клиент к шлюзу [Hydrat](https://github.com/only-hydrat/hydrat) для Windows и Linux:
получаете профиль в панели шлюза, запускаете одну команду — и указанный трафик идёт
через шлюз, который сам перебирает выходные маршруты (VLESS/REALITY, Tor, бесплатные ленты).

```
панель Hydrat → WireGuard-профиль (.conf) → hydrat-client → sing-box → интернет
```

## Что делает

- читает WireGuard-профиль, выданный панелью Hydrat (`[Interface]` + `[Peer]`);
- пишет конфиг sing-box с WireGuard-endpoint'ом до шлюза;
- два режима, можно включить оба сразу:
  - `tun` — весь трафик системы идёт через шлюз (нужны права администратора/root);
  - `socks` — локальный SOCKS/HTTP-прокси на `127.0.0.1:2080`, браузер или приложение
    настраивается на него;
- находит `sing-box` рядом с собой или в `PATH` и с флагом `-run` сразу запускает его.

## Скачать

Готовые архивы с `sing-box` внутри лежат в [Releases](../../releases):

- `hydrat-client-windows-amd64.zip` — Windows 10/11 x64;
- `hydrat-client-windows-arm64.zip` — Windows on ARM;
- `hydrat-client-linux-amd64.tar.gz`, `hydrat-client-linux-arm64.tar.gz` — Linux (включая
  Raspberry Pi / arm64-роутеры).

Каждый архив содержит `hydrat-client`, `sing-box`, лицензию sing-box и контрольную сумму.

## Быстрый старт

### Windows 10/11

1. Скачайте `hydrat-client-windows-amd64.zip`, распакуйте, например, в `C:\hydrat`.
2. В панели шлюза: «Клиенты» → создать устройство → скачать `.conf`.
3. PowerShell **от администратора**:

```powershell
cd C:\hydrat
.\hydrat-client.exe -profile C:\Users\you\Downloads\hydrat-phone.conf -out C:\hydrat\cfg -run
```

Пока окно открыто — VPN работает. Только прокси, без заворота системы:
`-only socks` и настройте приложение на `127.0.0.1:2080`.

### Linux

```sh
tar xzf hydrat-client-linux-amd64.tar.gz -C /opt/hydrat
sudo /opt/hydrat/hydrat-client -profile ~/hydrat-phone.conf -out /etc/hydrat-client --only tun -run
```

Только прокси (без root):

```sh
./hydrat-client -profile ~/hydrat-phone.conf -out ~/.config/hydrat-client --only socks
curl --socks5-hostname 127.0.0.1:2080 https://api.ipify.org
```

### Телефон

Приложение WireGuard из магазина + тот же `.conf` (или QR из панели). Клиент на телефоне
не нужен.

## Флаги

| Флаг | По умолчанию | Смысл |
|---|---|---|
| `-profile` | — | путь к `.conf` из панели, обязателен |
| `-out` | `.` | куда писать `singbox-hydrat.json` |
| `-only` | `tun,socks` | какие входы включить: `tun`, `socks` или оба |
| `-socks-port` | `2080` | порт локального прокси |
| `-run` | `false` | сразу запустить sing-box |
| `-version` | — | версия и платформа |

## Как это работает

1. Профиль разбирается: ключи, адрес внутри шлюза, MTU, DNS шлюза, endpoint, keepalive.
2. Собирается sing-box конфиг: WireGuard-endpoint (`hydrat`) → selector `proxy`
   (шлюз как основной выход, `direct` как ручной резерв) → входы `tun`/`mixed`.
3. DNS по умолчанию идёт на шлюз (`10.44.0.1`), чтобы имена резолвились на его стороне.
4. Адрес самого шлюза исключён из маршрутов TUN — иначе получилась бы петля.

## Ограничения

- `PresharedKey` не поддерживается: sing-box не умеет его для WireGuard-endpoint'ов.
  Клиент остановится и попросит профиль без PSK.
- Windows 7/8 не поддерживаются (ни Go, ни sing-box — им нужен Windows 10+).
- TUN на Windows требует прав администратора; без них используйте `-only socks`.
- Если endpoint задан доменом, в режиме `tun` клиент предупредит: sing-box должен
  резолвить его до поднятия туннеля. Надёжнее IP или запись в `hosts`.
- Шлюз — Linux-программа. Клиент только заворачивает трафик; перебор маршрутов
  живёт на шлюзе.

## Сборка из исходников

```sh
go build ./cmd/hydrat-client
go test ./...
```

Релиз: тег `vX.Y.Z` — workflow соберёт архивы под windows/amd64, windows/arm64,
linux/amd64, linux/arm64, положит внутрь sing-box и опубликует Release.
Версия sing-box задаётся переменной репозитория `SING_BOX_VERSION` (по умолчанию 1.14.4).

## Лицензия

MIT. `sing-box` распространяется под своей лицензией (см. `sing-box-LICENSE` в архиве)
и скачивается из официальных релизов.
