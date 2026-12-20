# Часть B. Захват и анализ трафика в консоли

## Стенд
ВМ Ubuntu с адресом `10.10.23.244`, интерфейс `enp0s1`.
## 1. Захват трафика

**Команда:**
```
sudo tcpdump -i enp0s1 -w my_capture.pcap -c 200
```

**Трафик во время захвата:**
```
curl http://example.com
ping -c 4 ya.ru
nslookup ya.ru
curl https://www.hse.ru
curl https://github.com
```

**Результат:**
```
tcpdump: listening on enp0s1, link-type EN10MB (Ethernet), snapshot length 262144 bytes
200 packets captured
213 packets received by filter
0 packets dropped by kernel
```

## 2. Анализ дампа

### Сводка протоколов

**Команда:**
```
tshark -r my_capture.pcap -q -z io,phs
```

**Результат:**
```
===================================================================
Protocol Hierarchy Statistics
Filter:

frame                                    frames:200 bytes:176296
  eth                                    frames:200 bytes:176296
    ip                                   frames:190 bytes:175735
      udp                                frames:23 bytes:2580
        ntp                              frames:8 bytes:720
        dns                              frames:14 bytes:1773
        mdns                             frames:1 bytes:87
      tcp                                frames:153 bytes:171759
        http                             frames:2 bytes:212
          data-text-lines                frames:1 bytes:71
        tls                              frames:35 bytes:42534
          tls                            frames:9 bytes:23633
      icmp                               frames:14 bytes:1396
    arp                                  frames:8 bytes:392
    ipv6                                 frames:2 bytes:169
      udp                                frames:1 bytes:107
        mdns                             frames:1 bytes:107
      icmpv6                             frames:1 bytes:62
===================================================================
```

**Вывод:** 153 пакета из 200 это TCP, в основном соединения с сайтами по HTTPS. На открытый HTTP приходится 2 пакета, запрос и ответ example.com. Остальное это служебный трафик системы.

### Список разговоров

**Команда:**
```
tshark -r my_capture.pcap -q -z conv,tcp
```

**Результат:**
```
================================================================================
TCP Conversations
Filter:<No Filter>
                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.10.23.244:55262         <-> 140.82.121.3:443                60 155 kB         46 4,879 bytes     106 160 kB     75.227015000        0.2995
10.10.23.244:58722         <-> 178.248.234.104:443             12 6,130 bytes      17 3,050 bytes      29 9,180 bytes  55.007371000        0.0462
10.10.23.244:35038         <-> 8.6.112.0:80                     5 1,274 bytes       7 545 bytes      12 1,819 bytes   2.766576000        0.0520
10.10.23.244:51794         <-> 91.189.91.111:4460               0 0 bytes         1 74 bytes        1 74 bytes   49.672872000        0.0000
10.10.23.244:55954         <-> 185.125.190.121:4460             0 0 bytes         1 74 bytes        1 74 bytes   49.882656000        0.0000
10.10.23.244:47926         <-> 185.125.190.122:4460             0 0 bytes         1 74 bytes        1 74 bytes   50.168090000        0.0000
10.10.23.244:52230         <-> 185.125.190.123:4460             0 0 bytes         1 74 bytes        1 74 bytes   50.364022000        0.0000
10.10.23.244:43432         <-> 91.189.91.112:4460               0 0 bytes         1 74 bytes        1 74 bytes   50.846304000        0.0000
10.10.23.244:48530         <-> 91.189.91.113:4460               0 0 bytes         1 74 bytes        1 74 bytes   51.046299000        0.0000
================================================================================
```

Без шифрования идёт только соединение с example.com.

### DNS-имена

**Команда:**
```
tshark -r my_capture.pcap -Y dns.flags.response==0 -T fields -e dns.qry.name
```

**Результат:**
```
example.com
connectivity-check.ubuntu.com
_ipp._tcp.local,_ipps._tcp.local
_ipp._tcp.local,_ipps._tcp.local
www.hse.ru
www.hse.ru
hse.ru
github.com
github.com
```

DNS не зашифрован, поэтому имена сайтов видны, даже если сам сайт открыт по HTTPS. `connectivity-check.ubuntu.com` и `_ipp._tcp.local` это запросы системы. Имени `ya.ru` в списке нет.

### HTTP-запросы

**Команда:**
```
tshark -r my_capture.pcap -Y http.request -T fields -e http.request.method -e http.host -e http.request.uri
```

**Результат:**
```
GET     example.com     /
```

В дампе один HTTP-запрос, `GET /` к example.com. Дургие запросы зашифрованы TLS и в список не попадают.

## 3. Данные в открытом виде

Пример открытых данных в дампе это страница example.com, переданная по HTTP.

**Поиск по содержимому:**
```
tshark -r my_capture.pcap -Y 'frame contains "Example Domain"'
```

![](screenshots/part_b/search.png)

Заголовок страницы найден в пакете №12, это ответ сервера.

**Содержимое соединения:**
```
tshark -r my_capture.pcap -q -z follow,tcp,ascii,0
```

![](screenshots/part_b/stream.png)

Запрос, заголовки и текст страницы читаются полностью. Логин или пароль, отправленный по HTTP, был бы виден так же. Защищает от этого HTTPS.
