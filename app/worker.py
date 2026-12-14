"""Run the analyzer in a separate, restricted process.

Why a subprocess instead of calling the parser directly?
The parser handles attacker-controlled bytes. If it hangs, eats memory or crashes, that
must not take the web server down with it. The child process gets:

- a hard wall-clock timeout (the process is killed, not asked nicely)
- a memory cap (RLIMIT_AS) and CPU cap (RLIMIT_CPU)
- no ability to write files (RLIMIT_FSIZE = 0) and no core dumps
- a scrubbed environment: it never sees DATABASE_URL or any other secret
"""

from __future__ import annotations

import json
import logging
import math
import os
import subprocess
import sys
from pathlib import Path

from .config import PROJECT_ROOT

logger = logging.getLogger(__name__)

MAX_REPORT_BYTES = 5 * 1024 * 1024


class AnalysisRejected(Exception):
    """The capture is invalid. The message is safe to show to the user."""


class AnalysisTimeout(Exception):
    """Analysis exceeded its time limit and was killed."""


class AnalysisFailed(Exception):
    """The worker crashed or returned garbage. Details are logged, never shown."""


def child_env() -> dict[str, str]:
    """The ONLY environment the worker sees. Deliberately nothing from our own env."""
    return {"PYTHONPATH": str(PROJECT_ROOT), "PYTHONDONTWRITEBYTECODE": "1"}


def _limits(memory_mb: int, cpu_seconds: int):
    def apply() -> None:
        import resource

        mem = memory_mb * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))

    return apply


def run_analysis(path: Path, *, timeout: float, memory_mb: int, max_bytes: int) -> dict:
    cmd = [
        sys.executable, "-m", "analyzer.cli", str(path),
        "--max-size-mb", str(max_bytes / (1024 * 1024)),
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=timeout,
            cwd=PROJECT_ROOT,
            env=child_env(),
            preexec_fn=_limits(memory_mb, math.ceil(timeout) + 2) if os.name == "posix" else None,
        )
    except subprocess.TimeoutExpired as exc:
        raise AnalysisTimeout from exc

    if proc.returncode == 2:  # the CLI's "this is not a usable capture" exit code
        message = proc.stderr.decode("utf-8", "replace").strip()
        message = message.removeprefix("error:").strip()
        raise AnalysisRejected(message[:200] or "The capture could not be read.")
    if proc.returncode != 0:
        logger.error("analysis worker failed (exit %s): %s", proc.returncode, proc.stderr[-500:])
        raise AnalysisFailed
    if len(proc.stdout) > MAX_REPORT_BYTES:
        logger.error("analysis report too large: %s bytes", len(proc.stdout))
        raise AnalysisFailed
    try:
        return json.loads(proc.stdout)
    except ValueError as exc:
        logger.error("analysis worker returned invalid JSON")
        raise AnalysisFailed from exc
