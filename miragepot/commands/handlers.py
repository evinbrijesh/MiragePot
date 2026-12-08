"""Built-in fake-filesystem command handlers."""

from __future__ import annotations

from typing import Any, Dict, Tuple, cast

from .paths import _normalize_path
from ..filesystem import FileMetadata, create_default_metadata
from .fake_content import binary_file_size, render_file_content


def _cmd_matches(stripped: str, name: str) -> bool:
    """Return True if ``stripped`` starts with command ``name`` at a word boundary.

    P1.1-04: Plain ``startswith()`` checks like ``stripped.startswith("cd")``
    match unrelated commands such as ``cdrom``, ``lsattr``, or ``psql``.  This
    helper ensures the character immediately following the command name is either
    a space (arguments follow) or end-of-string (bare command).
    """
    if stripped == name:
        return True
    return stripped.startswith(name + " ")


def _handle_cd(args: str, state: Dict[str, Any]) -> str:
    cwd = state.get("cwd", "/root")
    target = args.strip() or "/root"

    if target in ("~", "~/"):
        target = "/root"

    new_path = _normalize_path(cwd, target)
    directories = state.get("directories", set())

    if new_path not in directories:
        return f"bash: cd: {target}: No such file or directory\n"

    state["cwd"] = new_path
    return ""


def _handle_pwd(state: Dict[str, Any]) -> str:
    return cast(str, state.get("cwd", "/root")) + "\n"


def _handle_mkdir(args: str, state: Dict[str, Any]) -> str:
    cwd = state.get("cwd", "/root")
    directories = state.get("directories", set())

    parts = [p for p in args.split() if p]
    if not parts:
        return "mkdir: missing operand\n"

    output_lines = []
    for name in parts:
        new_path = _normalize_path(cwd, name)
        if new_path in directories:
            output_lines.append(f"mkdir: cannot create directory '{name}': File exists")
        else:
            directories.add(new_path)
    state["directories"] = directories
    if output_lines:
        return "\n".join(output_lines) + "\n"
    return ""


def _handle_touch(args: str, state: Dict[str, Any]) -> str:
    cwd = state.get("cwd", "/root")
    files: Dict[str, str] = state.get("files", {})

    parts = [p for p in args.split() if p]
    if not parts:
        return "touch: missing file operand\n"

    for name in parts:
        path = _normalize_path(cwd, name)
        # If file doesn't exist, create empty content
        if path not in files:
            files[path] = ""
    state["files"] = files
    return ""


def _handle_ls(args: str, state: Dict[str, Any]) -> str:
    """Handle ls command with basic flag support (-l, -a, -la, -al, etc.)."""
    cwd = state.get("cwd", "/root")
    directories = state.get("directories", set())
    files: Dict[str, str] = state.get("files", {})
    file_metadata: Dict[str, FileMetadata] = state.get("file_metadata", {})

    # Parse flags and target paths
    parts = args.strip().split()
    flags = ""
    targets = []

    for part in parts:
        if part.startswith("-"):
            flags += part[1:]  # Accumulate flags without the dash
        else:
            targets.append(part)

    if not targets:
        targets = [cwd]

    show_hidden = "a" in flags
    long_format = "l" in flags

    multi = len(targets) > 1
    output_sections = []

    for target in targets:
        target_path = _normalize_path(cwd, target)

        if target_path not in directories and target_path not in files:
            output_sections.append(
                f"ls: cannot access '{target}': No such file or directory"
            )
            continue

        # If target is a file, just show the file
        if target_path in files and target_path not in directories:
            name = target_path.split("/")[-1]
            if long_format:
                meta = file_metadata.get(target_path)
                if meta:
                    output_sections.append(meta.format_ls_long(name))
                else:
                    output_sections.append(
                        f"-rw-r--r-- 1 root root {binary_file_size(files.get(target_path, '')):>8} Jan 20 12:00 {name}"
                    )
            else:
                output_sections.append(name)
            continue

        # Collect children
        children = []
        prefix = target_path + "/" if target_path != "/" else "/"

        for d in directories:
            if d.startswith(prefix) and d != target_path:
                rel = d[len(prefix) :]
                if "/" not in rel and rel:
                    children.append((rel, "d", d))  # directory

        for fpath in files.keys():
            if fpath.startswith(prefix):
                rel = fpath[len(prefix) :]
                if "/" not in rel and rel:
                    children.append((rel, "f", fpath))  # file

        # Filter hidden files unless -a flag
        if not show_hidden:
            children = [
                (name, typ, path)
                for name, typ, path in children
                if not name.startswith(".")
            ]

        children = sorted(set(children), key=lambda x: x[0])

        section_lines = []
        if multi:
            section_lines.append(f"{target}:")

        if not children:
            if long_format:
                section_lines.append("total 0")
            output_sections.append("\n".join(section_lines))
            continue

        if long_format:
            # Calculate total blocks from actual file sizes (matching GNU ls behaviour:
            # 1 block = 512 bytes, directories count as 8 blocks = 4096 bytes each).
            total_blocks = 0
            for _name, _typ, _fp in children:
                _meta = file_metadata.get(_fp)
                if _meta:
                    _sz = _meta.size
                else:
                    _sz = 4096 if _typ == "d" else binary_file_size(files.get(_fp, ""))
                total_blocks += max(8, (_sz + 511) // 512)
            section_lines.append(f"total {total_blocks}")

            for name, typ, full_path in children:
                meta = file_metadata.get(full_path)
                if meta:
                    section_lines.append(meta.format_ls_long(name))
                else:
                    if typ == "d":
                        meta = create_default_metadata("", is_dir=True)
                    else:
                        _raw = files.get(full_path, "")
                        content = render_file_content(_raw, max_bytes=65536)
                        meta = create_default_metadata(content, is_dir=False)
                        meta.size = binary_file_size(_raw)
                    file_metadata[full_path] = meta
                    state["file_metadata"] = file_metadata
                    section_lines.append(meta.format_ls_long(name))
        else:
            section_lines.append("  ".join(name for name, _, _ in children))

        output_sections.append("\n".join(section_lines))

    if not output_sections:
        return ""
    return "\n".join(output_sections) + "\n"


def _handle_cat(args: str, state: Dict[str, Any]) -> str:
    cwd = state.get("cwd", "/root")
    files: Dict[str, str] = state.get("files", {})

    parts = [p for p in args.split() if p]
    if not parts:
        return "cat: missing file operand\n"

    output_parts = []
    for name in parts:
        path = _normalize_path(cwd, name)
        if path not in files:
            output_parts.append(f"cat: {name}: No such file or directory")
        else:
            # Show file content exactly
            output_parts.append(render_file_content(files[path]).rstrip("\n"))
    return "\n".join(output_parts) + ("\n" if output_parts else "")


def _handle_rm(args: str, state: Dict[str, Any]) -> str:
    """Simulate a very simple rm for files and empty directories.

    Only affects the in-memory fake filesystem; never touches real disk.
    """
    cwd = state.get("cwd", "/root")
    directories = state.get("directories", set())
    files: Dict[str, str] = state.get("files", {})

    parts = [p for p in args.split() if p]
    if not parts:
        return "rm: missing operand\n"

    # Separate flags from operands; collect -r/-R/-f/-i etc. but don't treat them as paths
    recursive = False
    force = False
    targets = []
    for p in parts:
        if p.startswith("-") and len(p) > 1 and not p.startswith("--"):
            if "r" in p.lower():
                recursive = True
            if "f" in p:
                force = True
        else:
            targets.append(p)

    if not targets:
        return "rm: missing operand\n"

    output_lines = []
    for name in targets:
        path = _normalize_path(cwd, name)
        if path in files:
            del files[path]
            continue
        if path in directories:
            # If directory has children, mimic "Directory not empty" unless -r/-rf
            prefix = path + "/" if path != "/" else "/"
            child_dirs = [d for d in directories if d.startswith(prefix) and d != path]
            child_files = [fp for fp in files.keys() if fp.startswith(prefix)]
            has_children = bool(child_dirs or child_files)
            if not recursive and has_children:
                output_lines.append(f"rm: cannot remove '{name}': Is a directory")
            elif not recursive and not has_children:
                output_lines.append(f"rm: cannot remove '{name}': Is a directory")
            else:
                # Recursive removal
                for d in child_dirs:
                    directories.discard(d)
                for fp in child_files:
                    del files[fp]
                directories.discard(path)
        else:
            output_lines.append(
                f"rm: cannot remove '{name}': No such file or directory"
            )

    state["directories"] = directories
    state["files"] = files

    if output_lines:
        return "\n".join(output_lines) + "\n"
    return ""


# ---------- Simple redirection parsing ----------


def _handle_echo_redirection(
    full_command: str, state: Dict[str, Any]
) -> Tuple[bool, str]:
    """Handle very simple forms of: echo TEXT > file and echo TEXT >> file.

    We do NOT implement full shell parsing; this is intentionally basic and
    should not execute anything for real. Only handles one '>' or '>>'.
    """
    stripped = full_command.strip()
    if not stripped.startswith("echo "):
        return False, ""

    # Determine redirection operator
    if ">>" in stripped:
        operator = ">>"
    elif ">" in stripped:
        operator = ">"
    else:
        return False, ""

    before, after = stripped.split(operator, 1)
    before = before.strip()  # "echo ... "
    after = after.strip()  # filename

    if not after:
        return True, "bash: syntax error near unexpected token `newline'\n"

    # Extract the text after "echo "
    text_part = before[5:].strip()  # remove 'echo '
    # Remove simple surrounding quotes
    if (
        len(text_part) >= 2
        and text_part[0] == text_part[-1]
        and text_part[0] in ("'", '"')
    ):
        text_part = text_part[1:-1]

    cwd = state.get("cwd", "/root")
    files: Dict[str, str] = state.get("files", {})

    target_path = _normalize_path(cwd, after)

    if operator == ">":
        files[target_path] = text_part + "\n"
    else:  # >>
        old = files.get(target_path, "")
        files[target_path] = old + text_part + "\n"

    state["files"] = files
    # echo normally prints the text as well
    return True, text_part + "\n"


def _handle_echo(stripped: str, state: Dict[str, Any]) -> str:
    """Handle echo command with env var expansion."""
    # Delegate redirection forms first
    handled_redir, out_redir = _handle_echo_redirection(stripped, state)
    if handled_redir:
        return out_redir
    # Plain echo: expand simple $VAR references from a small env dict
    _env = {
        "$SHELL": "/bin/bash",
        "$USER": state.get("username", "root"),
        "$HOME": "/root",
        "$PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "$0": "-bash",
        "$PWD": state.get("cwd", "/root"),
        "$LOGNAME": state.get("username", "root"),
    }
    text = stripped[5:].strip() if stripped.startswith("echo ") else ""
    # Remove surrounding quotes
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        text = text[1:-1]
    # Expand env vars
    for var, val in _env.items():
        text = text.replace(var, val)
    return text + "\n"


def _handle_history(stripped: str, state: Dict[str, Any]) -> str:
    """Handle history command."""
    from ..tty_handler import TTYState as _TTYState  # avoid circular at module level

    tty_st = state.get("tty_state")
    if tty_st is not None and hasattr(tty_st, "command_history"):
        hist = tty_st.command_history
    else:
        hist = []
    if not hist:
        return ""
    lines = [f"  {i + 1}  {cmd}" for i, cmd in enumerate(hist)]
    return "\n".join(lines) + "\n"
