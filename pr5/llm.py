import json, urllib.request

BASE_URL = "http://localhost:11434/v1"
MODEL = "qwen2.5:7b"

def ask(system_prompt: str, user_prompt: str) -> str:
    body = {
        "model": MODEL,
        "temperature": 0,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    req = urllib.request.Request(
        BASE_URL + "/chat/completions",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=1200) as resp:
        data = json.load(resp)
    return data["choices"][0]["message"]["content"]


if __name__ == "__main__":
    print(ask("Ты лаконичный помощник.", "Ответь одним словом: столица России?"))
