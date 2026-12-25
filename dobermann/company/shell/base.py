"""Command line parsing and execution shared by the simulated shells.

Nothing here starts a real process. Commands are Python methods that act on the
host's virtual disk, its process table and the company network.
"""
from __future__ import annotations

import asyncio
import fnmatch
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Awaitable, Callable

from ..core.fabric import NetError
from ..core.vfs import VfsError

if TYPE_CHECKING:
    from ..core.host import Host
    from ..runtime import Company

MAX_OUTPUT = 4 * 1024 * 1024
MAX_DEPTH = 8
MAX_COMMANDS = 2000


class ShellExit(Exception):
    pass


class ShellSyntaxError(Exception):
    pass


@dataclass
class Out:
    out: str = ""
    err: str = ""
    code: int = 0


@dataclass
class Command:
    words: list = field(default_factory=list)       # each word is a list of (text, quote)
    redirects: list = field(default_factory=list)   # (operator, word)


class ShellIO:
    """How a shell talks to whoever is using it. The default is non-interactive."""
    interactive = False

    async def write(self, text: str) -> None:
        pass

    async def readline(self, prompt: str = "", echo: bool = True) -> str | None:
        return None


OPERATORS = ("2>&1", "&>>", "2>>", "&&", "||", ">>", "&>", "2>", ";", "|", "&", ">", "<", "\n")


def tokenize(line: str, escape: str, single_quotes: bool, substitution: bool) -> list:
    tokens: list = []
    word: list | None = None
    i, n = 0, len(line)

    def add(text: str, quote: str) -> None:
        nonlocal word
        if word is None:
            word = []
        if word and word[-1][1] == quote:
            word[-1] = (word[-1][0] + text, quote)
        else:
            word.append((text, quote))

    def until_close(start: int) -> int:
        depth, j = 1, start
        while j < n and depth:
            depth += {"(": 1, ")": -1}.get(line[j], 0)
            j += 1
        if depth:
            raise ShellSyntaxError("unexpected EOF while looking for matching `)'")
        return j

    while i < n:
        char = line[i]
        operator = None
        if not (char == "2" and word is not None):       # 'file2>x' is a word, '2>x' is not
            operator = next((o for o in OPERATORS if line.startswith(o, i)), None)
        if operator:
            if word is not None:
                tokens.append(word)
                word = None
            tokens.append(operator)
            i += len(operator)
        elif char in " \t\r":
            if word is not None:
                tokens.append(word)
                word = None
            i += 1
        elif char == "#" and word is None and substitution:
            while i < n and line[i] != "\n":
                i += 1
        elif char == escape:
            add(line[i + 1: i + 2], "'")
            i += 2
        elif char == "'" and single_quotes:
            end = line.find("'", i + 1)
            if end < 0:
                raise ShellSyntaxError("unexpected EOF while looking for matching `''")
            add(line[i + 1:end], "'")
            i = end + 1
        elif char == '"':
            i += 1
            add("", '"')
            while i < n and line[i] != '"':
                if line[i] == escape and line[i + 1: i + 2] in ('"', "\\", "$", "`"):
                    add(line[i + 1], "'")
                    i += 2
                elif substitution and line.startswith("$(", i):
                    end = until_close(i + 2)
                    add(line[i:end], '"')
                    i = end
                else:
                    add(line[i], '"')
                    i += 1
            if i >= n:
                raise ShellSyntaxError('unexpected EOF while looking for matching `"\'')
            i += 1
        elif substitution and line.startswith("$(", i):
            end = until_close(i + 2)
            add(line[i:end], "")
            i = end
        elif substitution and char == "`":
            end = line.find("`", i + 1)
            if end < 0:
                raise ShellSyntaxError("unexpected EOF while looking for matching ``'")
            add("$(" + line[i + 1:end] + ")", "")
            i = end + 1
        else:
            add(char, "")
            i += 1
    if word is not None:
        tokens.append(word)
    return tokens


class Shell:
    escape, single_quotes, substitution = "\\", True, True
    prefix = "shell"
    fold_case = False

    def __init__(self, company: "Company", host: "Host", user: str, src: str = "-", io: ShellIO | None = None,
                 cwd: str = "/", env: dict | None = None) -> None:
        self.company, self.host, self.user, self.src = company, host, user, src
        self.vfs, self.net = host.vfs, company.fabric
        self.io = io or ShellIO()
        self.cwd = cwd
        self.env = env or {}
        self.code = 0
        self.depth = 0
        self.budget = MAX_COMMANDS
        self.history: list[str] = []

    # -- hooks -----------------------------------------------------------------
    def prompt(self) -> str:
        return "$ "

    def find(self, name: str) -> Callable[[list[str], str], Awaitable[Out]] | None:
        return getattr(self, "cmd_" + re.sub(r"\W", "_", name.lower() if self.fold_case else name), None)

    def not_found(self, name: str) -> Out:
        return Out(err=f"{name}: command not found\n", code=127)

    def record(self, argv: list[str]) -> None:
        """Write the host's own execution log."""

    def readable(self, path: str) -> bool:
        return self.vfs.can(self.user, path, "r")

    def writable(self, path: str) -> bool:
        return self.vfs.can(self.user, path, "w")

    # -- running -----------------------------------------------------------------
    async def execute(self, line: str, stdin: str = "") -> Out:
        """Run a command line and capture everything it prints."""
        if self.depth >= MAX_DEPTH:
            return Out(err=f"{self.prefix}: maximum nesting level exceeded\n", code=1)
        self.depth += 1
        out, err = [], []
        try:
            tokens = tokenize(line, self.escape, self.single_quotes, self.substitution)
            for connector, pipeline in self._parse(tokens):
                if (connector == "&&" and self.code) or (connector == "||" and not self.code):
                    continue
                result = await self._pipeline(pipeline, stdin)
                self.code = result.code
                out.append(result.out)
                err.append(result.err)
                if sum(map(len, out)) > MAX_OUTPUT:
                    err.append("output truncated\n")
                    break
        except ShellSyntaxError as problem:
            err.append(f"{self.prefix}: {problem}\n")
            self.code = 2
        finally:
            self.depth -= 1
        return Out("".join(out), "".join(err), self.code)

    def _parse(self, tokens: list) -> list[tuple[str, list[Command]]]:
        jobs, pipeline, command, connector = [], [], Command(), ";"
        at = 0

        def finish_command(required: bool) -> None:
            nonlocal command
            if command.words or command.redirects:
                pipeline.append(command)
            elif required:
                raise ShellSyntaxError("syntax error near unexpected token")
            command = Command()

        while at < len(tokens):
            token = tokens[at]
            at += 1
            if not isinstance(token, str):
                command.words.append(token)
            elif token == "2>&1":
                command.redirects.append((token, None))
            elif token in (">", ">>", "<", "2>", "2>>", "&>", "&>>"):
                if at >= len(tokens) or isinstance(tokens[at], str):
                    raise ShellSyntaxError("syntax error near unexpected token `newline'")
                command.redirects.append((token, tokens[at]))
                at += 1
            elif token == "|":
                finish_command(True)
            else:
                finish_command(token in ("&&", "||") or bool(pipeline))
                if pipeline:
                    jobs.append((connector, pipeline))
                    pipeline = []
                connector = token if token in ("&&", "||") else ";"
        finish_command(bool(pipeline))
        if pipeline:
            jobs.append((connector, pipeline))
        return jobs

    async def _pipeline(self, commands: list[Command], stdin: str) -> Out:
        errors, result = [], Out(stdin)
        for command in commands:
            result = await self._command(command, result.out)
            errors.append(result.err)
        return Out(result.out, "".join(errors), result.code)

    async def _command(self, command: Command, stdin: str) -> Out:
        try:
            argv = [w for word in command.words for w in await self.expand(word)]
            targets = []
            for operator, word in command.redirects:
                name = (await self.expand(word) or [""])[0] if word is not None else ""
                if operator == "<":
                    stdin = self.read(name)
                targets.append((operator, name))
            result = await self.dispatch(argv, stdin) if argv else Out()
            for operator, name in targets:
                if operator == "2>&1":
                    result.out, result.err = result.out + result.err, ""
                    continue
                if operator == "<":
                    continue
                if operator.startswith("&"):
                    data, result.out, result.err = result.out + result.err, "", ""
                elif operator.startswith("2"):
                    data, result.err = result.err, ""
                else:
                    data, result.out = result.out, ""
                if name.lower() not in ("/dev/null", "nul", "$null"):
                    self.write(name, data, append=operator.endswith(">>"))
            return result
        except (VfsError, NetError) as problem:
            return Out(err=f"{self.prefix}: {problem}\n", code=1)

    async def dispatch(self, argv: list[str], stdin: str) -> Out:
        self.budget -= 1
        if self.budget < 0:
            return Out(err=f"{self.prefix}: resource temporarily unavailable\n", code=1)
        self.record(argv)
        command = self.find(argv[0])
        if command is None:
            return self.not_found(argv[0])
        try:
            return await command(argv[1:], stdin)
        except (VfsError, NetError) as problem:
            return Out(err=f"{argv[0]}: {problem}\n", code=1)
        except (ValueError, IndexError, UnicodeError):
            return Out(err=f"{argv[0]}: invalid arguments\n", code=2)

    # -- expansion -----------------------------------------------------------------
    async def expand(self, word: list) -> list[str]:
        fields, started = [""], False
        pattern_ok = False
        for text, quote in word:
            if quote == "'":
                fields[-1] += text
                started = True
                continue
            value = await self.substitute(text)
            if quote == '"' or value == text:
                fields[-1] += value
                started = started or bool(value) or quote == '"'
            else:                                    # unquoted expansion splits into words
                pieces = value.split()
                if pieces:
                    fields[-1] += pieces[0]
                    fields.extend(pieces[1:])
                    started = True
            if not quote and any(c in text for c in "*?["):
                pattern_ok = True
        if not started and fields == [""]:
            return []
        if pattern_ok:
            fields = [match for f in fields for match in self.glob(f)]
        if word[0][1] == "" and fields[0].startswith("~"):
            fields[0] = self.home() + fields[0][1:]
        return fields

    async def substitute(self, text: str) -> str:
        if "$" not in text:
            return text
        out, i = [], 0
        while i < len(text):
            if text.startswith("$(", i):
                depth, j = 1, i + 2
                while j < len(text) and depth:
                    depth += {"(": 1, ")": -1}.get(text[j], 0)
                    j += 1
                out.append((await self.execute(text[i + 2: j - 1])).out.rstrip("\n"))
                i = j
            elif match := re.match(r"\$(?:\{(\w+)\}|(\w+)|([?$!]))", text[i:]):
                name = match[1] or match[2] or match[3]
                out.append(str(self.code) if name == "?" else "4242" if name == "$" else self.env.get(name, ""))
                i += match.end()
            else:
                out.append(text[i])
                i += 1
        return "".join(out)

    def glob(self, pattern: str) -> list[str]:
        if not any(c in pattern for c in "*?["):
            return [pattern]
        folder, _, leaf = pattern.replace("\\", "/").rpartition("/")
        base = self.vfs.norm(folder or ("/" if pattern.startswith("/") else "."), self.cwd)
        if any(c in folder for c in "*?[") or not self.vfs.is_dir(base) or not self.readable(base):
            return [pattern]
        names = [e.name for e in self.vfs.list(base) if fnmatch.fnmatchcase(e.name, leaf) and (leaf[0] == "." or e.name[0] != ".")]
        lead = pattern[: len(pattern) - len(leaf)]
        return [lead + name for name in names] or [pattern]

    def home(self) -> str:
        return "/"

    # -- files, with permission checks ---------------------------------------------
    def path(self, name: str) -> str:
        return self.vfs.norm(name, self.cwd)

    def read(self, name: str) -> str:
        path = self.path(name)
        if not self.vfs.exists(path) and self.vfs.can(self.user, path.rpartition("/")[0] or "/", "x"):
            raise VfsError(f"{name}: No such file or directory")
        if not self.readable(path):
            raise VfsError(f"{name}: Permission denied")
        return self.vfs.read_text(path)

    def write(self, name: str, data: str, append: bool = False) -> None:
        path = self.path(name)
        parent = path.rpartition("/")[0] or "/"
        if not self.vfs.is_dir(parent):
            raise VfsError(f"{name}: No such file or directory")
        if not self.writable(path):
            raise VfsError(f"{name}: Permission denied")
        self.vfs.write(path, data, owner=self.user, append=append)

    # -- interactive loop ------------------------------------------------------------
    async def interact(self) -> None:
        while True:
            line = await self.io.readline(self.prompt())
            if line is None:
                return
            self.budget = MAX_COMMANDS
            if line.strip():
                self.history.append(line)
                self.on_history(line)
            try:
                result = await self.execute(line)
            except ShellExit:
                return
            if result.out or result.err:
                await self.io.write(result.out + result.err)

    def on_history(self, line: str) -> None:
        pass


async def pump(reader, write: Callable[[str], Awaitable[None]]) -> None:
    while data := await reader.read(4096):
        await write(data)


def table(rows: list[list], gap: int = 2) -> str:
    if not rows:
        return ""
    widths = [max(len(str(row[i])) for row in rows) for i in range(len(rows[0]))]
    return "".join((" " * gap).join(str(c).ljust(w) for c, w in zip(row, widths)).rstrip() + "\n" for row in rows)


async def nap(seconds: float) -> None:
    await asyncio.sleep(min(max(seconds, 0), 30))
