"""Download command handlers (wget, curl, scp, tftp, ftp, rsync)."""

from __future__ import annotations

from typing import Any, Dict

from .paths import _normalize_path
from .fake_content import _fake_file_content
from ..download_capture import (
    DownloadAttempt,
    detect_download_attempt,
    get_url_domain,
)


def _handle_download_command(command: str, state: Dict[str, Any]) -> str:
    """Handle download commands (wget, curl, scp, tftp, ftp, rsync).

    Captures download attempt details for forensics and returns realistic
    fake output to make the honeypot appear genuine.
    """
    attempt = detect_download_attempt(command)
    if attempt is None:
        # Shouldn't happen if is_download_command() returned True, but handle gracefully
        return ""

    # Store the download attempt in session state
    download_attempts: list = state.get("download_attempts", [])
    download_attempts.append(attempt.to_dict())
    state["download_attempts"] = download_attempts

    # Generate realistic fake output based on the tool
    return _generate_download_response(attempt, state)


def _generate_download_response(attempt: DownloadAttempt, state: Dict[str, Any]) -> str:
    """Generate realistic fake output for download commands."""
    tool = attempt.tool
    source = attempt.source
    destination = attempt.destination

    if tool == "wget":
        return _generate_wget_response(attempt, state)
    elif tool == "curl":
        return _generate_curl_response(attempt, state)
    elif tool == "scp":
        return _generate_scp_response(attempt, state)
    elif tool == "tftp":
        return _generate_tftp_response(attempt, state)
    elif tool == "ftp":
        return _generate_ftp_response(attempt, state)
    elif tool == "rsync":
        return _generate_rsync_response(attempt, state)

    return ""


def _generate_wget_response(attempt: DownloadAttempt, state: Dict[str, Any]) -> str:
    """Generate realistic wget output."""
    source = attempt.source
    destination = attempt.destination
    flags = attempt.flags

    # Extract filename from URL
    filename = source.split("/")[-1] if "/" in source else "index.html"
    if not filename or filename == source:
        filename = "index.html"

    # Get domain
    domain = get_url_domain(source) or "unknown"

    # Check for quiet mode
    quiet = "-q" in flags or "--quiet" in flags

    if quiet:
        # Quiet mode - no output on success
        return ""

    # Check if output is to stdout (piped)
    if destination == "stdout (piped)" or destination == "-":
        # When piped, wget outputs to stdout which goes to next command
        return ""

    # Use specified destination filename or default
    output_file = destination or filename

    # Simulate realistic wget output
    output_lines = [
        f"--2024-01-15 12:00:00--  {source}",
        f"Resolving {domain} ({domain})... 93.184.216.34",
        f"Connecting to {domain} ({domain})|93.184.216.34|:80... connected.",
        "HTTP request sent, awaiting response... 200 OK",
        "Length: 1256 (1.2K) [text/html]",
        f"Saving to: '{output_file}'",
        "",
        f"{output_file}        100%[===================>]   1.23K  --.-KB/s    in 0s",
        "",
        f'2024-01-15 12:00:01 (12.3 MB/s) - "{output_file}" saved [1256/1256]',
        "",
    ]

    # Create the fake file in the filesystem
    cwd = state.get("cwd", "/root")
    if destination and destination.startswith("/"):
        file_path = destination
    elif destination:
        file_path = _normalize_path(cwd, destination)
    else:
        file_path = _normalize_path(cwd, filename)

    files = state.get("files", {})
    files[file_path] = _fake_file_content(source, output_file)
    state["files"] = files

    return "\n".join(output_lines)


def _generate_curl_response(attempt: DownloadAttempt, state: Dict[str, Any]) -> str:
    """Generate realistic curl output."""
    source = attempt.source
    destination = attempt.destination
    flags = attempt.flags
    method = attempt.method or "GET"

    # Check for silent mode
    silent = "-s" in flags or "--silent" in flags

    # If no output file specified, curl outputs to stdout
    if destination is None:
        # Return context-aware fake content to stdout
        return _fake_file_content(source)

    # If output file specified, show progress
    if not silent:
        output = f"""  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current
                                 Dload  Upload   Total   Spent    Left  Speed
100  1256  100  1256    0     0  12560      0 --:--:-- --:--:-- --:--:-- 12560
"""
    else:
        output = ""

    # Create the fake file in the filesystem
    cwd = state.get("cwd", "/root")
    if destination == "[remote filename]":
        # -O flag - use filename from URL
        filename = source.split("/")[-1] if "/" in source else "downloaded"
        file_path = _normalize_path(cwd, filename)
    elif destination.startswith("/"):
        file_path = destination
    else:
        file_path = _normalize_path(cwd, destination)

    files = state.get("files", {})
    files[file_path] = _fake_file_content(source, destination)
    state["files"] = files

    return output


def _generate_scp_response(attempt: DownloadAttempt, state: Dict[str, Any]) -> str:
    """Generate realistic scp output."""
    source = attempt.source
    destination = attempt.destination

    if not destination:
        return "scp: missing destination\n"

    # Extract filename
    if ":" in source:
        # Remote source: user@host:/path/file
        filename = source.split(":")[-1].split("/")[-1]
    else:
        filename = source.split("/")[-1]

    if not filename:
        filename = "file"

    # Create the fake file
    cwd = state.get("cwd", "/root")
    if destination.startswith("/"):
        file_path = destination
        if destination.endswith("/"):
            file_path = destination + filename
    else:
        file_path = _normalize_path(cwd, destination)
        if destination.endswith("/") or destination in (".", "./"):
            file_path = _normalize_path(cwd, filename)

    files = state.get("files", {})
    files[file_path] = _fake_file_content(source, filename)
    state["files"] = files

    # scp shows progress
    return f"{filename}                                     100% 1256     1.2KB/s   00:00\n"


def _generate_tftp_response(attempt: DownloadAttempt, state: Dict[str, Any]) -> str:
    """Generate realistic tftp output."""
    source = attempt.source
    destination = attempt.destination
    method = attempt.method or "get"

    if method == "get":
        filename = destination or "file"
        return f"Received 1256 bytes in 0.1 seconds\n"
    else:
        return f"Sent 1256 bytes in 0.1 seconds\n"


def _generate_ftp_response(attempt: DownloadAttempt, state: Dict[str, Any]) -> str:
    """Generate realistic ftp connection output.

    FTP is interactive, so we simulate the initial connection.
    """
    source = attempt.source

    # Extract host from ftp://host format
    host = source.replace("ftp://", "").split("/")[0]

    return f"""Connected to {host}.
220 (vsFTPd 3.0.3)
Name ({host}:root): """


def _generate_rsync_response(attempt: DownloadAttempt, state: Dict[str, Any]) -> str:
    """Generate realistic rsync output."""
    source = attempt.source
    destination = attempt.destination

    if not destination:
        return "rsync: missing destination\n"

    # Extract filename from source
    if ":" in source:
        filename = source.split(":")[-1].split("/")[-1]
    else:
        filename = source.split("/")[-1]

    if not filename:
        filename = "files"

    # Create the fake file/directory
    cwd = state.get("cwd", "/root")
    if destination.startswith("/"):
        file_path = destination
    else:
        file_path = _normalize_path(cwd, destination)

    files = state.get("files", {})
    if filename:
        # If destination looks like a directory (ends with /), put file inside
        if file_path.endswith("/"):
            file_path = file_path + filename
        files[file_path] = _fake_file_content(source, filename)
    state["files"] = files

    return f"""sending incremental file list
{filename}
              1,256 100%    0.00kB/s    0:00:00 (xfr#1, to-chk=0/1)
"""
