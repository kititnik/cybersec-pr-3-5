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
curl http://example.com/?pair=07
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
262 packets received by filter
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

frame                                    frames:200 bytes:30080
  eth                                    frames:200 bytes:30080
    arp                                  frames:6 bytes:294
    ip                                   frames:194 bytes:29786
      udp                                frames:46 bytes:5086
        dns                              frames:46 bytes:5086
      tcp                                frames:56 bytes:16956
        http                             frames:2 bytes:220
          data-text-lines                frames:1 bytes:71
        tls                              frames:18 bytes:12460
          tls                            frames:1 bytes:320
      icmp                               frames:92 bytes:7744
===================================================================
```

Больше всего в дампе ICMP, 92 пакета из 200, это `ping` и `traceroute`. На TCP приходится 56 пакетов, в основном соединения с сайтами по HTTPS. 2 пакета открытого HTTP запрос и ответ example.com. DNS 46 пакетов, остальные 6 это ARP.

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
10.10.23.244:60302         <-> 178.248.234.104:443             15 6,411 bytes      18 3,250 bytes      33 9,661 bytes    58.480602000         0.1018
10.10.23.244:53326         <-> 8.6.112.7:80                     5 1,264 bytes       7 553 bytes      12 1,817 bytes     4.841544000         0.2911
10.10.23.244:41452         <-> 140.82.121.3:443                 4 3,374 bytes       7 2,104 bytes      11 5,478 bytes    66.534867000         0.0937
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
   67  44.828947   10.10.20.1 -> 10.10.23.244 ICMP 102 Time-to-live exceeded (Time to live exceeded in transit)
   69  44.831535   10.10.20.1 -> 10.10.23.244 ICMP 102 Time-to-live exceeded (Time to live exceeded in transit)
   70  44.831535   10.10.20.1 -> 10.10.23.244 ICMP 102 Time-to-live exceeded (Time to live exceeded in transit)
   71  44.831535 94.29.127.102 -> 10.10.23.244 ICMP 110 Time-to-live exceeded (Time to live exceeded in transit)
   72  44.831535 94.29.127.102 -> 10.10.23.244 ICMP 110 Time-to-live exceeded (Time to live exceeded in transit)
   73  44.831535 94.29.127.102 -> 10.10.23.244 ICMP 110 Time-to-live exceeded (Time to live exceeded in transit)
   74  44.831535 94.29.127.101 -> 10.10.23.244 ICMP 110 Time-to-live exceeded (Time to live exceeded in transit)
   75  44.831535 94.29.127.101 -> 10.10.23.244 ICMP 110 Time-to-live exceeded (Time to live exceeded in transit)
   76  44.831535 94.29.127.101 -> 10.10.23.244 ICMP 110 Time-to-live exceeded (Time to live exceeded in transit)
   77  44.832442 95.64.136.193 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
   78  44.832442 95.64.136.193 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
   79  44.832442 95.64.136.193 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
   80  44.832442 212.188.6.45 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
   81  44.832442 212.188.6.45 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
   82  44.832443 212.188.6.45 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
   86  44.884164 195.34.53.206 -> 10.10.23.244 ICMP 182 Time-to-live exceeded (Time to live exceeded in transit)
   95  45.077705 195.34.50.18 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
   96  45.080262 195.34.50.240 -> 10.10.23.244 ICMP 182 Time-to-live exceeded (Time to live exceeded in transit)
  101  45.126317 195.34.50.18 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
  102  45.126317 195.34.50.112 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
  110  45.178078 195.34.50.112 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
  121  45.227427 212.188.1.92 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
  122  45.227427 212.188.1.92 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
  123  45.229989 212.188.1.92 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
  124  45.229989 212.188.75.18 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
  133  45.270843 212.188.75.18 -> 10.10.23.244 ICMP 70 Time-to-live exceeded (Time to live exceeded in transit)
```

Это ответы промежуточных узлов на `traceroute`. Он отправляет пакеты с растущим TTL, и узел, на котором TTL закончился, сообщает об этом. Так виден маршрут до ya.ru. Остальной ICMP в дампе это запросы и ответы `ping` и самого `traceroute`.

### DNS-имена

**Команда:**
```
tshark -r my_capture.pcap -Y dns.flags.response==0 -T fields -e dns.qry.name
```

**Результат:**
```
example.com
example.com
ya.ru
ya.ru
242.44.88.77.in-addr.arpa
github.com
github.com
3.121.82.140.in-addr.arpa
1.20.10.10.in-addr.arpa
193.136.64.95.in-addr.arpa
102.127.29.94.in-addr.arpa
101.127.29.94.in-addr.arpa
45.6.188.212.in-addr.arpa
206.53.34.195.in-addr.arpa
18.50.34.195.in-addr.arpa
112.50.34.195.in-addr.arpa
92.1.188.212.in-addr.arpa
18.75.188.212.in-addr.arpa
242.55.88.77.in-addr.arpa
www.hse.ru
www.hse.ru
hse.ru
github.com
```

DNS не зашифрован, поэтому имена сайтов видны, даже если сам сайт открыт по HTTPS.

### HTTP-запросы

**Команда:**
```
tshark -r my_capture.pcap -Y http.request -T fields -e http.request.method -e http.host -e http.request.uri
```

**Результат:**
```
GET     example.com     /?pair=07
```

В дампе один HTTP-запрос, `GET /?pair=07` к example.com. Маркер пары 07 виден прямо в адресе. Другие запросы зашифрованы TLS и в список не попадают.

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
