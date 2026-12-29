#!/usr/bin/env python3
"""Descriptografa codigos de aparencia do Once Human.

Uso:   python once_human_decode.py ENTRADA [saida.json]
ENTRADA pode ser: codigo curto (28 letras, ex. N8Cyi...), link /file/..., ou
um arquivo de texto contendo o codigo longo em Base64.
Requer: python -m pip install cryptography
"""
import base64, json, os, re, sys, urllib.request
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY = b"h73FaceQrcodeData2yJpAesSecret01"
B57 = "23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
HOSTS = {"C": "h73.fp.ps.netease.com", "N": "h73na.fp.ps.easebar.com", "T": "h73na-tw.fp.ps.easebar.com"}
LINK = re.compile(r"https://(%s)/file/\w+" % "|".join(map(re.escape, HOSTS.values())))


def short_to_url(code):
    n = 0
    for ch in code[1:]:
        n = n * len(B57) + B57.index(ch)
    head, tail = divmod(n, 62 ** 10)
    s = ""
    for _ in range(10):
        tail, r = divmod(tail, 62)
        s = B62[r] + s
    return "https://%s/file/%024x%s" % (HOSTS[code[0]], head, s)


def decrypt(text):
    raw = base64.b64decode("".join(text.split()), validate=True)
    if len(raw) < 32 or len(raw) % 16:
        raise ValueError("tamanho invalido: o codigo esta incompleto?")
    d = Cipher(algorithms.AES(KEY), modes.CBC(raw[:16])).decryptor()
    p = d.update(raw[16:]) + d.finalize()
    n = p[-1]
    if not 1 <= n <= 16 or p[-n:] != bytes([n]) * n:
        raise ValueError("nao foi possivel descriptografar (codigo alterado ou chave trocada pelo jogo)")
    return json.loads(p[:-n].decode("utf-8"))


def load(arg):
    if os.path.isfile(arg):
        with open(arg, encoding="utf-8") as f:
            return f.read()
    if re.fullmatch(r"[%s][%s]{27}" % ("".join(HOSTS), B57), arg):
        arg = short_to_url(arg)
    if LINK.fullmatch(arg):
        with urllib.request.urlopen(arg, timeout=30) as r:
            return r.read().decode("ascii")
    return arg


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    out = json.dumps(decrypt(load(sys.argv[1])), indent=2, ensure_ascii=False)
    if len(sys.argv) > 2:
        with open(sys.argv[2], "w", encoding="utf-8") as f:
            f.write(out)
        print("salvo em", sys.argv[2])
    else:
        print(out)
