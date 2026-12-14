import os
from llm import ask

LOG = "access.log"

SYSTEM = ("Ты аналитик информационной безопасности. Прочитай записи журнала веб-сервера, "
            "составь сводку подозрительной активности и предложи действия.")

def tail(path, n=50):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.readlines()[-n:]


lines = tail(LOG)
prompt = "Журнал:\n" + "".join(lines)
print(ask(SYSTEM, prompt))
