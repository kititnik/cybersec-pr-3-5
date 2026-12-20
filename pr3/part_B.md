# Часть B. Захват и анализ трафика в консоли

## Стенд
ВМ Ubuntu с адресом `10.10.23.244`, интерфейс `enp0s1`.
## 1. Захват трафика

**Команда:**
```
sudo tcpdump -i enp0s1 -w my_capture.pcap -c 200
```

- `-i enp0s1` - интерфейс, с которого снимается трафик
- `-w my_capture.pcap` - файл, в который записываются пакеты
- `-c 200` - остановиться после 200 пакетов

`sudo` нужен, потому что захват доступен только администратору.

**Трафик во время захвата:**
```
curl http://example.com
ping -c 5 ya.ru
ping -c 5 github.com
nslookup ya.ru
traceroute -I ya.ru
curl https://www.hse.ru
curl https://github.com
```

**Результат:**
```
tcpdump: listening on enp0s1, link-type EN10MB (Ethernet), snapshot length 262144 bytes
200 packets captured
348 packets received by filter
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

frame                                    frames:200 bytes:30473
  eth                                    frames:200 bytes:30473
    ip                                   frames:189 bytes:29876
      udp                                frames:57 bytes:6311
        dns                              frames:52 bytes:5864
        ntp                              frames:4 bytes:360
        mdns                             frames:1 bytes:87
      tcp                                frames:62 bytes:17577
        http                             frames:2 bytes:212
          data-text-lines                frames:1 bytes:71
        tls                              frames:24 bytes:13280
          tls                            frames:1 bytes:321
      icmp                               frames:70 bytes:5988
    arp                                  frames:10 bytes:490
    ipv6                                 frames:1 bytes:107
      udp                                frames:1 bytes:107
        mdns                             frames:1 bytes:107
===================================================================
```

Больше всего в дампе ICMP, 70 пакетов из 200, это `ping` и `traceroute`. На TCP приходится 62 пакета, в основном соединения с сайтами по HTTPS. 2 пакета открытого HTTP запрос и ответ example.com. DNS 52 пакета, остальное служебный трафик системы.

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
10.10.23.244:52104         <-> 178.248.234.104:443             12 6,130 bytes      17 3,050 bytes      29 9,180 bytes    67.035177000         0.0392
10.10.23.244:37716         <-> 140.82.121.3:443                 8 3,861 bytes      11 2,569 bytes      19 6,430 bytes    76.426568000         0.1532
10.10.23.244:57556         <-> 8.6.112.0:80                     5 1,274 bytes       7 545 bytes      12 1,819 bytes    13.955954000         0.0367
10.10.23.244:53692         <-> 91.189.91.111:4460               0 0 bytes         1 74 bytes        1 74 bytes     75.690192000         0.0000
10.10.23.244:58900         <-> 185.125.190.122:4460             0 0 bytes         1 74 bytes        1 74 bytes     76.546976000         0.0000
================================================================================
```

Без шифрования идёт только соединение с example.com.

### ICMP

**Команда:**
```
tshark -r my_capture.pcap -Y 'icmp.type == 11'
```

**Результат:**
```
   89  52.345159   10.10.20.1 -> 10.10.23.244 ICMP 102 Time-to-live exceeded (Time to live exceeded in transit)
   91  52.347554   10.10.20.1 -> 10.10.23.244 ICMP 102 Time-to-live exceeded (Time to live exceeded in transit)
   92  52.347554   10.10.20.1 -> 10.10.23.244 ICMP 102 Time-to-live exceeded (Time to live exceeded in transit)
   93  52.356238 95.64.136.193 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
   94  52.356238 95.64.136.193 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
   95  52.357337 94.29.127.101 -> 10.10.23.244 ICMP 110 Time-to-live exceeded (Time to live exceeded in transit)
   96  52.357337 94.29.127.101 -> 10.10.23.244 ICMP 110 Time-to-live exceeded (Time to live exceeded in transit)
   97  52.357337 94.29.127.102 -> 10.10.23.244 ICMP 110 Time-to-live exceeded (Time to live exceeded in transit)
   98  52.357337 94.29.127.102 -> 10.10.23.244 ICMP 110 Time-to-live exceeded (Time to live exceeded in transit)
   99  52.357337 94.29.127.102 -> 10.10.23.244 ICMP 110 Time-to-live exceeded (Time to live exceeded in transit)
  100  52.357337 94.29.127.101 -> 10.10.23.244 ICMP 110 Time-to-live exceeded (Time to live exceeded in transit)
  101  52.358583 95.64.136.193 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
  102  52.360858 212.188.6.45 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
  103  52.360858 212.188.6.45 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
  104  52.360858 212.188.6.45 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
  108  52.396356 212.188.33.42 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
```

Это ответы промежуточных узлов на `traceroute`. Он отправляет пакеты с растущим TTL, и узел, на котором TTL закончился, сообщает об этом. Так виден маршрут до ya.ru. Остальной ICMP в дампе это запросы и ответы `ping` и самого `traceroute`.

### DNS-имена

**Команда:**
```
tshark -r my_capture.pcap -Y dns.flags.response==0 -T fields -e dns.qry.name
```

**Результат:**
```
2.ntp.ubuntu.com
2.ntp.ubuntu.com
3.ntp.ubuntu.com
3.ntp.ubuntu.com
4.ntp.ubuntu.com
4.ntp.ubuntu.com
example.com
example.com
ya.ru
ya.ru
56.193.180.213.in-addr.arpa
github.com
github.com
3.121.82.140.in-addr.arpa
1.20.10.10.in-addr.arpa
193.136.64.95.in-addr.arpa
102.127.29.94.in-addr.arpa
101.127.29.94.in-addr.arpa
45.6.188.212.in-addr.arpa
42.33.188.212.in-addr.arpa
www.hse.ru
www.hse.ru
hse.ru
connectivity-check.ubuntu.com
github.com
_ipp._tcp.local,_ipps._tcp.local
_ipp._tcp.local,_ipps._tcp.local
```

DNS не зашифрован, поэтому имена сайтов видны, даже если сам сайт открыт по HTTPS.

### HTTP-запросы

**Команда:**
```
tshark -r my_capture.pcap -Y http.request -T fields -e http.request.method -e http.host -e http.request.uri
```

**Результат:**
```
GET     example.com     /
```

В дампе один HTTP-запрос, `GET /` к example.com. Другие запросы зашифрованы TLS и в список не попадают.

## 3. Данные в открытом виде

Пример открытых данных в дампе это страница example.com, переданная по HTTP.

**Поиск по содержимому:**
```
tshark -r my_capture.pcap -Y 'frame contains "Example Domain"'
```

![](screenshots/part_b/search.png)

Заголовок страницы найден в пакете №28, это ответ сервера.

**Содержимое соединения:**
```
tshark -r my_capture.pcap -q -z follow,tcp,ascii,0
```

![](screenshots/part_b/stream.png)

Запрос, заголовки и текст страницы читаются полностью. Логин или пароль, отправленный по HTTP, был бы виден так же. Защищает от этого HTTPS.
