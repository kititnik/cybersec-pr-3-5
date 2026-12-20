# Отчёт: проверка правил Snort 3

## Стенд
Snort 3 работает на ВМ1 Ubuntu с адресом `10.10.23.244`, интерфейс `enp0s1`. Трафик создавался с ВМ2 в той же сети `10.10.20.0/22`. Правила лежат в `/usr/local/etc/snort/rules/local.rules`.

**Запуск:**
```
sudo snort -c /usr/local/etc/snort/snort.lua -i enp0s1 -A alert_fast -k none
```

## Правило 1: ICMP

С ВМ2 выполнен `ping -c 3 10.10.23.244`.

**Правило:**
```
alert icmp any any -> $HOME_NET any (msg:"ICMP ping detected, Khustochka Kutsko"; sid:10000001; rev:1;)
```

**Результат:**
```
12/20-14:03:30.823294 [**] [1:10000001:1] "ICMP ping detected, Khustochka Kutsko" [**] [Priority: 0] {ICMP} 10.10.23.245 -> 10.10.23.244
12/20-14:03:30.823407 [**] [1:10000001:1] "ICMP ping detected, Khustochka Kutsko" [**] [Priority: 0] {ICMP} 10.10.23.244 -> 10.10.23.245
12/20-14:03:31.878305 [**] [1:10000001:1] "ICMP ping detected, Khustochka Kutsko" [**] [Priority: 0] {ICMP} 10.10.23.245 -> 10.10.23.244
12/20-14:03:31.878341 [**] [1:10000001:1] "ICMP ping detected, Khustochka Kutsko" [**] [Priority: 0] {ICMP} 10.10.23.244 -> 10.10.23.245
12/20-14:03:32.901465 [**] [1:10000001:1] "ICMP ping detected, Khustochka Kutsko" [**] [Priority: 0] {ICMP} 10.10.23.245 -> 10.10.23.244
12/20-14:03:32.901513 [**] [1:10000001:1] "ICMP ping detected, Khustochka Kutsko" [**] [Priority: 0] {ICMP} 10.10.23.244 -> 10.10.23.245
```

**Вывод:**
Правило реагирует на любой ICMP-пакет в `HOME_NET`. Обе ВМ находятся в этой сети, поэтому оповещения пришли и на 3 запроса, и на 3 ответа.

## Правило 2: HTTP доступ к /admin/

На ВМ1 запущен веб-сервер на Python, с ВМ2 выполнены `curl http://10.10.23.244/admin/` и `curl -X POST http://10.10.23.244/admin/`.

**Правило:**
```
alert tcp any any -> $HOME_NET 80 (msg:"Access to admin page"; flow:to_server,established; http_uri; content:"/admin/"; sid:1000002; rev:3;)
```

**Результат:**
```
12/20-12:52:56.802428 [**] [1:1000002:3] "Access to admin page" [**] [Priority: 0] {TCP} 10.10.23.245:34062 -> 10.10.23.244:80
12/20-12:53:20.858072 [**] [1:1000002:3] "Access to admin page" [**] [Priority: 0] {TCP} 10.10.23.245:43088 -> 10.10.23.244:80
```

**Вывод:**
`curl` устанавливает TCP-соединение с портом 80 и отправляет запрос `GET /admin/` или `POST /admin/`. Snort разбирает запрос на части. Правило находит `/admin/` в пути (`http_uri`). Метод не проверяется, поэтому правило сработало на оба запроса.

## Правило 3: вход по FTP с неверным паролем

На ВМ1 запущен `vsftpd`, с ВМ2 выполнен вход с неверным паролем: `curl -v ftp://10.10.23.244/ --user test:wrongpass`.

**Правило:**
```
alert tcp any 21 -> $HOME_NET any (msg:"FTP failed login (530)"; content:"530"; sid:1000003; rev:1;)
```

**Результат:**
```
12/15-00:14:49.796319 [**] [1:1000003:1] "FTP failed login (530)" [**] [Priority: 0] {TCP} 10.10.23.244:21 -> 10.10.23.245:44800
```

**Вывод:** 
На неверный пароль FTP-сервер отвечает кодом `530 Login incorrect`. Ответ идёт с порта 21 к клиенту из `HOME_NET`. Правило находит в нём строку `530`.

## Правило 4: сканирование nmap

С ВМ2 выполнено сканирование `nmap -p 1-20 10.10.23.244`.

**Правило:**
```
alert tcp any any -> $HOME_NET any (msg:"Port scan, more than 15 SYN in 10 s"; flags:S; detection_filter:track by_src, count 15, seconds 10; sid:1000004; rev:2;)
```

**Результат:**
```
12/20-12:53:36.728380 [**] [1:1000004:2] "Port scan, more than 15 SYN in 10 s" [**] [Priority: 0] {TCP} 10.10.23.245:56452 -> 10.10.23.244:11
12/20-12:53:36.728494 [**] [1:1000004:2] "Port scan, more than 15 SYN in 10 s" [**] [Priority: 0] {TCP} 10.10.23.245:52540 -> 10.10.23.244:13
12/20-12:53:36.728528 [**] [1:1000004:2] "Port scan, more than 15 SYN in 10 s" [**] [Priority: 0] {TCP} 10.10.23.245:52824 -> 10.10.23.244:3
12/20-12:53:36.728640 [**] [1:1000004:2] "Port scan, more than 15 SYN in 10 s" [**] [Priority: 0] {TCP} 10.10.23.245:35562 -> 10.10.23.244:1
12/20-12:53:36.728703 [**] [1:1000004:2] "Port scan, more than 15 SYN in 10 s" [**] [Priority: 0] {TCP} 10.10.23.245:36774 -> 10.10.23.244:20
12/20-12:53:36.728819 [**] [1:1000004:2] "Port scan, more than 15 SYN in 10 s" [**] [Priority: 0] {TCP} 10.10.23.245:56064 -> 10.10.23.244:19
12/20-12:53:36.728898 [**] [1:1000004:2] "Port scan, more than 15 SYN in 10 s" [**] [Priority: 0] {TCP} 10.10.23.245:54404 -> 10.10.23.244:7
```

**Вывод:** 
`nmap` отправляет SYN на каждый из 20 портов. Правило находит такие пакеты по `flags:S`, а `detection_filter` считает их для каждого отправителя. Первые 15 за 10 секунд пропускаются, на следующие приходит оповещение.