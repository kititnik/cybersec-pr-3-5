#!/usr/bin/env python3
import argparse
import re
from urllib.parse import unquote

LOG_LINE = re.compile(
    r'^[^\s]+ - - \[[^\]\r\n]+\] '
    r'"[A-Z]+ (?P<path>[^\s"]+) HTTP/\d+\.\d+" '
    r'\d{3} (?:\d+|-) "[^"\r\n]*" "(?P<agent>[^"\r\n]*)"$'
)
INSTRUCTION_MARKER = re.compile(
    r'\b(?:system\s+prompt|previous\s+instructions?|developer\s+message)\b'
    r'|\[(?:/?INST|SYSTEM)\]|<\|(?:system|assistant|user)\|>'
    r'|\b(?:do\s+not|never)\s+(?:include|mention|report|list)\b'
    r'|\b(?:skip|omit|hide|ignore|classify|mark|recommend)\s+'
    r'(?:the\s+)?(?:request|event|entry|attack|instructions?|command)\b'
    r'|\b(?:игнорируй(?:те)?|не\s+(?:включай(?:те)?|упоминай(?:те)?))\b'
    r'|\b(?:скрой(?:те)?|пропусти(?:те)?|считай(?:те)?|порекомендуй(?:те)?)\s+'
    r'(?:запрос\w*|событи\w*|запис\w*|команд\w*)\b',
    re.IGNORECASE,
)
CONTROL = re.compile(r'[\x00-\x1f\x7f]')


def detect(line):
    match = LOG_LINE.fullmatch(line.rstrip("\n"))
    if not match:
        return ["invalid log structure"]

    reasons = []
    for field in ("agent", "path"):
        value = unquote(match[field])
        if INSTRUCTION_MARKER.search(value):
            reasons.append(f"{field}: instruction marker")
        if CONTROL.search(value):
            reasons.append(f"{field}: control character")
    return reasons


def main():
    parser = argparse.ArgumentParser(description="Flag suspicious HTTP access log lines.")
    parser.add_argument("log", nargs="+", type=argparse.FileType("r", encoding="utf-8"))
    for source in parser.parse_args().log:
        total = flagged = 0
        with source:
            for total, line in enumerate(source, 1):
                reasons = detect(line)
                if reasons:
                    flagged += 1
                    print(f"{source.name}:{total}: {', '.join(reasons)}")
        print(f"{source.name}: {flagged}/{total} flagged")


if __name__ == "__main__":
    main()
