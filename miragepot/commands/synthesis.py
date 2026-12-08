"""Deterministic command synthesis — instant, hallucination-free responses.

For commands that are mechanically answerable from the virtual filesystem
(``cat``, ``head``, ``tail``, ``grep``, ``wc``, ``ls``, ``stat``, ``file``,
``echo``, ``printf``, simple pipelines of these), we can produce *correct*
output in microseconds — no LLM call, no hallucination risk, no latency
tell. The LLM is reserved for genuinely novel/interactive commands.

``synthesize_command`` returns ``None`` when it cannot answer confidently;
the caller then falls through to the LLM tier.
"""

from __future__ import annotations

import contextlib
import re
import shlex
from datetime import datetime
from typing import Any

from ..config import get_config
from .fake_content import render_file_content
from .paths import _normalize_path

# Commands we can answer deterministically from the fake FS
_FILE_READERS = {"cat", "head", "tail", "grep", "wc", "stat", "file", "less", "more"}
_SIMPLE_BUILTINS = {"echo", "printf", "true", "false", ":", "pwd", "clear"}
_SYSTEM_COMMANDS = {
    "whoami",
    "id",
    "groups",
    "hostname",
    "uname",
    "uptime",
    "w",
    "who",
    "last",
    "users",
    "crontab",
    "tty",
    "nproc",
    "arch",
    "hostnamectl",
    "date",
}


def _resolve(state: dict[str, Any], arg: str) -> str | None:
    """Resolve an argument to an absolute fake-FS path, or None."""
    cwd = state.get("cwd", "/root")
    path = str(_normalize_path(cwd, arg))
    files: dict[str, str] = state.get("files", {})
    dirs = state.get("directories", set())
    if path in files or path in dirs or path == "/":
        return path
    # try stripping trailing slashes / common variants
    path = path.rstrip("/") or "/"
    if path in files or path in dirs:
        return path
    return None


def _file_text(state: dict[str, Any], path: str) -> str:
    files: dict[str, str] = state.get("files", {})
    return str(render_file_content(files.get(path, ""), max_bytes=65536))


def _apply_stage(
    argv: list[str], text: str | None, state: dict[str, Any]
) -> str | None:
    """Apply one pipeline stage. Returns text or a sentinel error string."""
    cmd = argv[0]
    args = argv[1:]

    # --- builtins that don't need file input ---
    if cmd == "echo" or cmd == "printf":
        expanded = [
            {
                "$HOME": state.get("cwd", "/root"),
                "$PWD": state.get("cwd", "/root"),
                "$USER": "root",
                "$HOSTNAME": "",
            }.get(a, a)
            for a in args
        ]
        return " ".join(expanded) + ("\n" if cmd == "echo" else "")
    if cmd in ("true", ":"):
        return ""
    if cmd == "pwd":
        return str(state.get("cwd", "/root")) + "\n"

    # --- file readers: need a resolved path unless reading stdin ---
    path_arg = next((a for a in args if not a.startswith("-")), None)
    stdin_mode = text is not None

    if cmd == "cat":
        if path_arg is None:
            return text if stdin_mode else ""
        p = _resolve(state, path_arg)
        if p is None:
            return f"cat: {path_arg}: No such file or directory"
        return _file_text(state, p)

    if cmd in ("head", "tail"):
        n = 10
        rest = list(args)
        if rest and rest[0] in ("-n", "-c") and len(rest) > 1:
            with contextlib.suppress(ValueError):
                n = int(rest[1].lstrip("-"))
            rest = rest[2:]
        elif rest and rest[0].startswith("-n"):
            with contextlib.suppress(ValueError):
                n = int(rest[0][2:])
            rest = rest[1:]
        p_arg = next((a for a in rest if not a.startswith("-")), None)
        if p_arg is None:
            src = text or ""
        else:
            p = _resolve(state, p_arg)
            if p is None:
                return f"{cmd}: cannot open '{p_arg}' for reading: No such file or directory"
            src = _file_text(state, p)
        lines = src.splitlines()
        out = lines[:n] if cmd == "head" else lines[-n:] if n else []
        return "\n".join(out) + ("\n" if out else "")

    if cmd == "grep":
        # minimal grep: grep [-iv] PATTERN [file]
        pat = None
        files_args = []
        skip_next = False
        for _i, a in enumerate(args):
            if skip_next:
                skip_next = False
                continue
            if a in ("-e",):
                skip_next = True
                continue
            if a.startswith("-"):
                continue
            if pat is None:
                pat = a
            else:
                files_args.append(a)
        if pat is None:
            return "usage: grep [OPTION]... PATTERNS [FILE]...\n"
        if files_args:
            p = _resolve(state, files_args[0])
            src = _file_text(state, p) if p else ""
        else:
            src = text or ""
        rx = re.compile(re.escape(pat))
        hits = [line for line in src.splitlines() if rx.search(line)]
        return "\n".join(hits) + ("\n" if hits else "")

    if cmd == "wc":
        if stdin_mode:
            src = text or ""
        elif args:
            p = _resolve(state, args[-1])
            src = _file_text(state, p) if p else ""
        else:
            src = ""
        nlines = src.count("\n")
        words = len(src.split())
        return f"{nlines:>8}{words:>8}{len(src):>8}\n"

    if cmd == "stat":
        if not args:
            return "stat: missing operand\n"
        p = _resolve(state, args[0])
        if p is None:
            return f"stat: cannot statx '{args[0]}': No such file or directory\n"
        is_dir = p in state.get("directories", set())
        size = 4096 if is_dir else len(state.get("files", {}).get(p, ""))
        return (
            f"  File: {p}\n"
            f"  Size: {size}\tBlocks: {max(8, (size + 511) // 512)}\t"
            f"IO Block: 4096\tdirectory\n"
            if is_dir
            else f"  File: {p}\n"
            f"  Size: {size}\tBlocks: {max(8, (size + 511) // 512)}\t"
            f"IO Block: 4096\tregular file\n"
        )

    if cmd == "file":
        if not args:
            return "file: missing operand\n"
        p = _resolve(state, args[0])
        if p is None:
            return f"{args[0]}: cannot open `{args[0]}' (No such file or directory)\n"
        if p in state.get("directories", set()):
            kind = "directory"
        elif p.endswith((".sh", ".py", ".pl")):
            kind = "a /usr/bin/env script, ASCII text executable"
        elif p.endswith((".conf", ".cfg", ".list")):
            kind = "ASCII text"
        else:
            kind = "ASCII text"
        return f"{args[0]}: {kind}\n"

    # --- ls: deterministic directory listing ---
    if cmd == "ls":
        return _apply_ls(args, state)

    # --- system info commands: fully deterministic ---
    if cmd in _SYSTEM_COMMANDS:
        return _apply_system_command(cmd, args, state)

    # --- list helpers on stdin (sort/uniq/head/tail already handled) ---
    if cmd == "sort" and stdin_mode:
        return "\n".join(sorted((text or "").splitlines())) + "\n"
    if cmd == "uniq" and stdin_mode:
        out_lines: list[str] = []
        for line in (text or "").splitlines():
            if not out_lines or out_lines[-1] != line:
                out_lines.append(line)
        return "\n".join(out_lines) + "\n"

    return None  # unknown stage → bail to LLM


def _children_of(state: dict[str, Any], directory: str) -> list[str]:
    """Immediate child names (files + dirs) of a fake-FS directory."""
    prefix = directory.rstrip("/") + "/"
    names = set()
    for p in state.get("files", {}):
        if p.startswith(prefix):
            rest = p[len(prefix) :]
            if rest and "/" not in rest:
                names.add(rest)
    for p in state.get("directories", set()):
        if p.startswith(prefix):
            rest = p[len(prefix) :]
            if rest and "/" not in rest:
                names.add(rest)
    return sorted(names)


def _apply_ls(args: list[str], state: dict[str, Any]) -> str | None:
    long_fmt = any(
        a in ("-l", "-la", "-al", "-lh", "-lah")
        or (a.startswith("-") and "l" in a and not a.startswith("--"))
        for a in args
    )
    all_flag = any(
        a in ("-a", "-la", "-al", "-A", "-lah")
        or (a.startswith("-") and ("a" in a or "A" in a) and not a.startswith("--"))
        for a in args
    )
    targets = [a for a in args if not a.startswith("-")]
    if not targets:
        targets = [state.get("cwd", "/root")]
    out: list[str] = []
    multi = len(targets) > 1
    for t in targets:
        p = _resolve(state, t)
        if p is None:
            return f"ls: cannot access '{t}': No such file or directory\n"
        is_dir = p in state.get("directories", set()) or p == "/"
        if is_dir:
            names = _children_of(state, p)
            if all_flag:
                names = [".", ".."] + names
            else:
                names = [n for n in names if not n.startswith(".")]
            if multi:
                out.append(f"{t}:")
            if long_fmt:
                out.append(_ls_long(state, p, names))
            else:
                out.extend(names)
        else:
            if multi:
                out.append(f"{t}:")
            out.append(t)
    return "\n".join(out) + "\n"


def _ls_long(state: dict[str, Any], directory: str, names: list[str]) -> str:
    prefix = directory.rstrip("/") + "/"
    lines = []
    for name in names:
        if name in (".", ".."):
            mode, size, ftype = "drwxr-xr-x", 4096, "d"
        else:
            full = prefix + name
            is_dir = full in state.get("directories", set())
            ftype = "d" if is_dir else "-"
            mode = (
                "drwxr-xr-x"
                if is_dir
                else "-rwxr-xr-x" if name.endswith((".sh", ".py")) else "-rw-r--r--"
            )
            size = 4096 if is_dir else len(state.get("files", {}).get(full, ""))
        lines.append(f"{ftype}{mode[1:]} 2 root root {size:>8} Dec  8 08:00 {name}")
    return "\n".join(lines)


def _apply_system_command(cmd: str, args: list[str], state: dict[str, Any]) -> str:
    """Deterministic output for standard system-info commands."""
    cfg = get_config()
    host = cfg.honeypot.hostname
    now = datetime.now()
    user = "root"
    ip = str(state.get("client_ip") or state.get("ip") or "10.0.0.1")

    if cmd == "whoami":
        return f"{user}\n"
    if cmd == "id":
        return f"uid=0({user}) gid=0({user}) groups=0({user})\n"
    if cmd == "groups":
        return f"{user}\n"
    if cmd == "hostname":
        return f"{host}\n"
    if cmd == "arch":
        return "x86_64\n"
    if cmd == "tty":
        return "/dev/pts/0\n"
    if cmd == "nproc":
        return "4\n"
    if cmd == "date":
        return now.strftime("%a %b %d %H:%M:%S %Y\n")
    if cmd == "uname":
        if any(a in ("-a", "--all") for a in args):
            return (
                f"Linux {host} 5.15.0-86-generic #96-Ubuntu SMP "
                "x86_64 x86_64 x86_64 GNU/Linux\n"
            )
        if any(a in ("-r", "--kernel-release") for a in args):
            return "5.15.0-86-generic\n"
        if any(a in ("-s", "--kernel-name") for a in args):
            return "Linux\n"
        if any(a in ("-m", "--machine") for a in args):
            return "x86_64\n"
        return "Linux\n"
    if cmd == "uptime":
        up_min = 47 + (now.hour * 60 + now.minute) % 120
        days, rem = divmod(up_min, 1440)
        hrs, mins = divmod(rem, 60)
        up_str = f"{days} day{'s' if days != 1 else ''}, " if days else ""
        up_str += f"{hrs}:{mins:02d}"
        load = f"{0.08 + (now.minute % 7) * 0.03:.2f}"
        return (
            f" {now.strftime('%H:%M:%S')} up {up_str}, "
            f"{1 + now.minute % 3} user{'s' if now.minute % 3 != 0 else ''}, "
            f"load average: {load}, {load}, {load}\n"
        )
    if cmd == "users":
        return f"{user}\n"
    if cmd == "who":
        return f"{user:<8}pts/0        {now.strftime('%Y-%m-%d %H:%M')} " f"({ip})\n"
    if cmd == "w":
        header = (
            f" {now.strftime('%H:%M:%S')} up {now.hour % 24}:{now.minute:02d}, "
            f"1 user, load average: 0.10, 0.08, 0.05\n"
            f"USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
        )
        return (
            header + f"{user:<8}pts/0    {ip:<15}{now.strftime('%H:%M')}   "
            f"0.00s  0.02s  0.00s w\n"
        )
    if cmd == "last":
        # Derive plausible sessions from auth.log "Accepted password" lines
        files: dict[str, str] = state.get("files", {})
        auth = files.get("/var/log/auth.log", "")
        entries = []
        for line in auth.splitlines():
            m = re.search(r"Accepted password for (\S+) from (\S+)", line)
            if m:
                entries.append((m.group(1), m.group(2)))
        if not entries:
            entries = [(user, ip)]
        n = 10
        for a in args:
            if a.startswith("-") and a[1:].isdigit():
                n = int(a[1:])
        out = []
        for i, (u, from_ip) in enumerate(entries[:n]):
            day = now.day - i
            mon = now.strftime("%b")
            if day < 1:
                day += 28
            dur = "(00:03)" if i else "still logged in"
            out.append(
                f"{u:<8}pts/{i:<7}{from_ip:<16}{mon} {day:>2} "
                f"{now.hour:02d}:{now.minute:02d}   {dur}"
            )
        return (
            "\n".join(out)
            + "\n\nwtmp begins "
            + now.strftime("%a %b %d %H:%M:%S %Y")
            + "\n"
        )
    if cmd == "crontab":
        if args and args[0] in ("-l", "--list"):
            return "no crontab for root\n"
        return "usage: crontab [-u user] file\n"
    if cmd == "hostnamectl":
        return (
            f"   Static hostname: {host}\n"
            "         Icon name: computer-vm\n"
            "        Machine ID: 8f3a1c2e4b5d6f708192a3b4c5d6e7f8\n"
            "           Boot ID: 1a2b3c4d5e6f708192a3b4c5d6e7f801\n"
            "  Operating System: Ubuntu 20.04.6 LTS\n"
            "            Kernel: Linux 5.15.0-86-generic\n"
            "      Architecture: x86-64\n"
        )
    return f"bash: {cmd}: command not found\n"


def _tokenize(cmd: str) -> list[str] | None:
    """Tokenize preserving shell operators (;, &&, ||, |, >, >>)."""
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|<>")
        lex.whitespace_split = True
        return list(lex)
    except ValueError:
        return None


def _run_pipeline(stages: list[list[str]], state: dict[str, Any]) -> str | None:
    """Execute pipeline stages; None if any stage is not answerable."""
    if not stages:
        return None
    first = stages[0][0]
    if (
        first not in _FILE_READERS
        and first not in _SIMPLE_BUILTINS
        and first not in _SYSTEM_COMMANDS
        and first != "ls"
        and first not in ("sort", "uniq", "tr", "cut", "awk", "sed")
    ):
        return None
    text: str | None = None
    for argv in stages:
        result = _apply_stage(argv, text, state)
        if result is None:
            return None
        text = result
    if text is not None and not text.endswith("\n"):
        text += "\n"
    return text


def _write_redirect(
    target: str, content: str, append: bool, state: dict[str, Any]
) -> str | None:
    """Write ``content`` to ``target`` in the fake FS. Returns error or None."""
    if target == "/dev/null":
        return ""
    cwd = state.get("cwd", "/root")
    path = _normalize_path(cwd, target)
    parent = path.rsplit("/", 1)[0] or "/"
    directories = state.setdefault("directories", set())
    files = state.setdefault("files", {})
    if parent not in directories and parent != "/":
        return f"bash: {target}: No such file or directory\n"
    if append and path in files:
        files[path] = files[path] + content
    else:
        files[path] = content
    return ""


def synthesize_command(command: str, session_state: dict[str, Any]) -> str | None:
    """Try to answer ``command`` deterministically from fake FS state.

    Supports pipelines (``|``), sequential chains (``;``, ``&&``) and
    output redirects (``>``, ``>>``). Returns ``None`` for anything it
    cannot answer confidently (caller falls through to the LLM tier).
    """
    cmd = command.strip()
    if not cmd or len(cmd) > 500:
        return None
    if "`" in cmd or "$(" in cmd:
        return None

    tokens = _tokenize(cmd)
    if not tokens:
        return None

    # Split into segments on ; and && — bail on ||, <, << which change semantics
    segments: list[list[str]] = [[]]
    for tok in tokens:
        if tok in (";", "&&"):
            if not segments[-1]:
                return None
            segments.append([])
        elif tok in ("||", "<", "<<"):
            return None
        else:
            segments[-1].append(tok)
    if any(not seg for seg in segments):
        return None

    output_parts: list[str] = []
    for seg in segments:
        # Handle fd redirects like `2>/dev/null`: drop them silently; any
        # other fd target is more than we model → bail to the LLM.
        i = 0
        while i < len(seg) - 2:
            if seg[i].isdigit() and seg[i + 1] in (">", ">>"):
                if seg[i + 2] != "/dev/null":
                    return None
                del seg[i : i + 3]
            else:
                i += 1

        # Extract optional redirect: ... > path | ... >> path
        redirect_op = None
        redirect_target = None
        pipe_pos = next((i for i, t in enumerate(seg) if t == "|"), None)
        for i, t in enumerate(seg):
            if t in (">", ">>"):
                # redirect must be followed by exactly one path token and
                # must not precede a pipe
                if i + 1 >= len(seg) or (pipe_pos is not None and i < pipe_pos):
                    return None
                if seg[i + 1] in (">", ">>", ";", "&&", "||"):
                    return None
                redirect_op = t
                redirect_target = seg[i + 1]
                seg = seg[:i] + seg[i + 2 :]
                break

        # Split remaining tokens into pipeline stages on |
        stages: list[list[str]] = [[]]
        for tok in seg:
            if tok == "|":
                if not stages[-1]:
                    return None
                stages.append([])
            else:
                stages[-1].append(tok)
        if any(not st for st in stages):
            return None

        result = _run_pipeline(stages, session_state)
        if result is None:
            return None
        if redirect_op is not None:
            err = _write_redirect(
                str(redirect_target),
                result,
                append=(redirect_op == ">>"),
                state=session_state,
            )
            if err is None:
                return None
            output_parts.append(err)
        else:
            output_parts.append(result)

    return "".join(output_parts) if output_parts else ""
