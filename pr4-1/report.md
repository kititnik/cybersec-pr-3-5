# Отчёт: проверка правил Snort 3

## Стенд
Snort 3 работает на ВМ1 Ubuntu с адресом `10.10.23.244`, интерфейс `enp0s1`. Трафик создавался с ВМ2 в той же сети `10.10.20.0/22`. Правила лежат в `/usr/local/etc/snort/rules/local.rules`.

**Запуск:**
```
sudo snort -c /usr/local/etc/snort/snort.lua -i enp0s1 -A alert_fast -k none
```

## Правило 1: HTTP доступ к /admin.php

На ВМ1 запущен веб-сервер на Python, с ВМ2 выполнен `curl http://10.10.23.244/admin.php`.

**Правило:**
```
alert tcp any any -> $HOME_NET 80 (msg:"Access to admin page"; flow:to_server,established; http_method; content:"GET"; http_uri; content:"/admin.php"; sid:1000002; rev:2;)
```

**Результат:**
```
12/14-23:46:00.663978 [**] [1:1000002:2] "Access to admin page" [**] [Priority: 0] {TCP} 10.10.23.245:47022 -> 10.10.23.244:80
```

**Вывод:**
`curl` устанавливает TCP-соединение с портом 80 и отправляет запрос `GET /admin.php`. Snort разбирает запрос на части. Правило находит `GET` в методе (`http_method`) и `/admin.php` в пути (`http_uri`).

## Эксперимент 2: вход по FTP с неверным паролем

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

## Эксперимент 3: сканирование nmap

С ВМ2 выполнено сканирование `sudo nmap -sX -p 21,80 10.10.23.244`.

**Правило:**
```
alert tcp any any <> any any (msg:"Unusual TCP flags FIN+PSH+URG"; flags:FPU,12; sid:1000004; rev:1;)
```

**Результат:**
```
12/15-00:16:51.779722 [**] [1:1000004:1] "Unusual TCP flags FIN+PSH+URG" [**] [Priority: 0] {TCP} 10.10.23.245:54329 -> 10.10.23.244:21
12/15-00:16:51.779736 [**] [1:1000004:1] "Unusual TCP flags FIN+PSH+URG" [**] [Priority: 0] {TCP} 10.10.23.245:54329 -> 10.10.23.244:80
```

**Вывод:** 
`nmap -sX` отправляет TCP-пакеты с флагами FIN, PSH и URG. В обычном соединении такая комбинация не используется. Правило отлавливает флаги благодаря `flags:FPU,12`.