"""Parsers for NGINX (`nginx -T`) and HAProxy configuration text.

Both return flat lists of Directive(ctx, name, args). They are tolerant: unknown
syntax is skipped rather than raising, and nothing is executed or fetched.
"""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field


@dataclass
class Directive:
    ctx: tuple
    name: str
    args: list[str] = field(default_factory=list)

    def text(self) -> str:
        where = "/".join(c for c in self.ctx if c) or "main"
        return f"{self.name} {' '.join(self.args)}  [{where}]".strip()


def _nginx_tokens(text: str):
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
        elif c == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif c in ";{}":
            yield c
            i += 1
        elif c in "\"'":
            q, j, buf = c, i + 1, []
            while j < n and text[j] != q:
                if text[j] == "\\" and j + 1 < n:
                    j += 1
                buf.append(text[j])
                j += 1
            yield "".join(buf)
            i = j + 1
        else:
            j = i
            while j < n and not text[j].isspace() and text[j] not in ";{}":
                if text[j] == "$" and j + 1 < n and text[j + 1] == "{":  # ${var}
                    while j < n and text[j] != "}":
                        j += 1
                j += 1
            yield text[i:j]
            i = max(j, i + 1)


def parse_nginx(text: str) -> list[Directive]:
    out: list[Directive] = []
    ctx: list[str] = []
    cur: list[str] = []
    for tok in _nginx_tokens(text):
        if tok == "{":
            ctx.append(cur[0].lower() if cur else "")
            cur = []
        elif tok == "}":
            if ctx:
                ctx.pop()
            cur = []
        elif tok == ";":
            if cur:
                out.append(Directive(tuple(ctx), cur[0].lower(), cur[1:]))
            cur = []
        else:
            cur.append(tok)
    return out


HAPROXY_SECTIONS = {"global", "defaults", "frontend", "backend", "listen", "userlist", "peers", "resolvers",
                    "mailers", "cache", "program", "http-errors", "ring", "fcgi-app"}


def parse_haproxy(text: str) -> list[Directive]:
    out: list[Directive] = []
    section: tuple = ("", "")
    for raw in text.splitlines():
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()
        if not line:
            continue
        try:
            toks = shlex.split(line)
        except ValueError:
            toks = line.split()
        if not toks:
            continue
        if toks[0].lower() in HAPROXY_SECTIONS and not raw[:1].isspace():
            section = (toks[0].lower(), toks[1] if len(toks) > 1 else "")
            continue
        out.append(Directive(section, toks[0].lower(), toks[1:]))
    return out
