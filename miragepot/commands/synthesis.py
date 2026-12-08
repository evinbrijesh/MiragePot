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

import re
import shlex
from datetime import datetime
from typing import Any, Dict, List, Optional

from ..config import get_config
from .fake_content import render_file_content
from .paths import _normalize_path

# Commands we can answer deterministically from the fake FS
_FILE_READERS = {"cat", "head", "tail", "grep", "wc", "stat", "file", "less", "more"}
_SIMPLE_BUILTINS = {"echo", "printf", "true", "false", ":", "pwd", "clear"}
_SYSTEM_COMMANDS = {
    "whoami", "id", "groups", "hostname", "uname", "uptime", "w", "who",
    "last", "users", "crontab", "tty", "nproc", "arch", "hostnamectl", "date",
}


def _resolve(state: Dict[str, Any], arg: str) -> Optional[str]:
    """Resolve an argument to an absolute fake-FS path, or None."""
    cwd = state.get("cwd", "/root")
    path = _normalize_path(cwd, arg)
    files: Dict[str, str] = state.get("files", {})
    dirs = state.get("directories", set())
    if path in files or path in dirs or path == "/":
        return path
    # try stripping trailing slashes / common variants
    path = path.rstrip("/") or "/"
    if path in files or path in dirs:
        return path
    return None


def _file_text(state: Dict[str, Any], path: str) -> str:
    files: Dict[str, str] = state.get("files", {})
    return render_file_content(files.get(path, ""), max_bytes=65536)


def _split_pipeline(command: str) -> List[List[str]]:
    """Split a command line into pipeline stages of argv lists."""
    stages = []
    for segment in re.split(r"\|(?!\|)", command):
        segment = segment.strip()
        if not segment:
            continue
        try:
            argv = shlex.split(segment)
        except ValueError:
            return []
        if argv:
            stages.append(argv)
    return stages


def _apply_stage(argv: List[str], text: Optional[str], state: Dict[str, Any]) -> Optional[str]:
    """Apply one pipeline stage. Returns text or a sentinel error string."""
    cmd = argv[0]
    args = argv[1:]

    # --- builtins that don't need file input ---
    if cmd == "echo" or cmd == "printf":
        expanded = [
            {"$HOME": state.get("cwd", "/root"), "$PWD": state.get("cwd", "/root"),
             "$USER": "root", "$HOSTNAME": ""}.get(a, a)
            for a in args
        ]
        return " ".join(expanded) + ("\n" if cmd == "echo" else "")
    if cmd in ("true", ":"):
        return ""
    if cmd == "pwd":
        return state.get("cwd", "/root") + "\n"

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
            try:
                n = int(rest[1].lstrip("-"))
            except ValueError:
                pass
            rest = rest[2:]
        elif rest and rest[0].startswith("-n"):
            try:
                n = int(rest[0][2:])
            except ValueError:
                pass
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
        for i, a in enumerate(args):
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
        hits = [l for l in src.splitlines() if rx.search(l)]
        return "\n".join(hits) + ("\n" if hits else "")

    if cmd == "wc":
        src = text if stdin_mode else (_file_text(state, _resolve(state, args[-1]))
                                     if args and _resolve(state, args[-1]) else "")
        lines = src.count("\n")
        words = len(src.split())
        return f"{lines:>8}{words:>8}{len(src):>8}\n"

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
            f"IO Block: 4096\tdirectory\n" if is_dir else
            f"  File: {p}\n"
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
        return "\n".join(sorted(text.splitlines())) + "\n"
    if cmd == "uniq" and stdin_mode:
        out_lines = []
        for l in text.splitlines():
            if not out_lines or out_lines[-1] != l:
                out_lines.append(l)
        return "\n".join(out_lines) + "\n"

    return None  # unknown stage → bail to LLM


def _children_of(state: Dict[str, Any], directory: str) -> List[str]:
    """Immediate child names (files + dirs) of a fake-FS directory."""
    prefix = directory.rstrip("/") + "/"
    names = set()
    for p in state.get("files", {}):
        if p.startswith(prefix):
            rest = p[len(prefix):]
            if rest and "/" not in rest:
                names.add(rest)
    for p in state.get("directories", set()):
        if p.startswith(prefix):
            rest = p[len(prefix):]
            if rest and "/" not in rest:
                names.add(rest)
    return sorted(names)


def _apply_ls(args: List[str], state: Dict[str, Any]) -> Optional[str]:
    long_fmt = any(a in ("-l", "-la", "-al", "-lh", "-lah") or
                   (a.startswith("-") and "l" in a and not a.startswith("--"))
                   for a in args)
    all_flag = any(a in ("-a", "-la", "-al", "-A", "-lah") or
                   (a.startswith("-") and ("a" in a or "A" in a)
                    and not a.startswith("--")) for a in args)
    targets = [a for a in args if not a.startswith("-")]
    if not targets:
        targets = [state.get("cwd", "/root")]
    out: List[str] = []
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


def _ls_long(state: Dict[str, Any], directory: str, names: List[str]) -> str:
    prefix = directory.rstrip("/") + "/"
    lines = []
    for name in names:
        if name in (".", ".."):
            mode, size, ftype = "drwxr-xr-x", 4096, "d"
        else:
            full = prefix + name
            is_dir = full in state.get("directories", set())
            ftype = "d" if is_dir else "-"
            mode = ("drwxr-xr-x" if is_dir else
                    "-rwxr-xr-x" if name.endswith((".sh", ".py")) else
                    "-rw-r--r--")
            size = 4096 if is_dir else len(state.get("files", {}).get(full, ""))
        lines.append(f"{ftype}{mode[1:]} 2 root root {size:>8} Dec  8 08:00 {name}")
    return "\n".join(lines)


def _apply_system_command(cmd: str, args: List[str], state: Dict[str, Any]) -> str:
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
        return (
            f"{user:<8}pts/0        {now.strftime('%Y-%m-%d %H:%M')} "
            f"({ip})\n"
        )
    if cmd == "w":
        header = (
            f" {now.strftime('%H:%M:%S')} up {now.hour % 24}:{now.minute:02d}, "
            f"1 user, load average: 0.10, 0.08, 0.05\n"
            f"USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
        )
        return (
            header
            + f"{user:<8}pts/0    {ip:<15}{now.strftime('%H:%M')}   "
            f"0.00s  0.02s  0.00s w\n"
        )
    if cmd == "last":
        # Derive plausible sessions from auth.log "Accepted password" lines
        files: Dict[str, str] = state.get("files", {})
        auth = files.get("/var/log/auth.log", "")
        entries = []
        for line in auth.splitlines():
            m = re.search(
                r"Accepted password for (\S+) from (\S+)", line
            )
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
        return "\n".join(out) + "\n\nwtmp begins " + now.strftime("%a %b %d %H:%M:%S %Y") + "\n"
    if cmd == "crontab":
        if args and args[0] in ("-l", "--list"):
            return "no crontab for root\n"
        return "usage: crontab [-u user] file\n"
    if cmd == "hostnamectl":
        return (
            "   Static hostname: {h}\n"
            "         Icon name: computer-vm\n"
            "        Machine ID: 8f3a1c2e4b5d6f708192a3b4c5d6e7f8\n"
            "           Boot ID: 1a2b3c4d5e6f708192a3b4c5d6e7f801\n"
            "  Operating System: Ubuntu 20.04.6 LTS\n"
            "            Kernel: Linux 5.15.0-86-generic\n"
            "      Architecture: x86-64\n".format(h=host)
        )
    return f"bash: {cmd}: command not found\n"


def synthesize_command(command: str, session_state: Dict[str, Any]) -> Optional[str]:
    """Try to answer ``command`` deterministically from fake FS state.

    Returns the terminal output string, or ``None`` if the command is not
    mechanically answerable (caller should use the LLM tier).
    """
    cmd = command.strip()
    if not cmd or len(cmd) > 500:
        return None
    # skip obvious shell metacharacters we don't model
    if any(tok in cmd for tok in ("`", "$(", ">", ">>", "&&", "||", ";")):
        return None

    stages = _split_pipeline(cmd)
    if not stages:
        return None

    # First stage must be a known deterministic command or a file reader
    first = stages[0][0]
    if first not in _FILE_READERS and first not in _SIMPLE_BUILTINS \
            and first not in _SYSTEM_COMMANDS and first != "ls" \
            and first not in ("sort", "uniq", "tr", "cut", "awk", "sed"):
        return None

    text: Optional[str] = None
    for argv in stages:
        result = _apply_stage(argv, text, session_state)
        if result is None:
            return None
        text = result

    # strip a single trailing newline then re-add for terminal feel
    if text is not None and not text.endswith("\n"):
        text += "\n"
    return text
