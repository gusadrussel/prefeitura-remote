"""Make connection failures actionable without logging remote input or secrets."""

from pathlib import Path
import traceback


class ConnectionFailure(RuntimeError):
    def __init__(self, stage: str, reason: str):
        super().__init__(reason)
        self.stage = stage
        self.reason = reason


def safe_traceback(error: BaseException, tb=None) -> str:
    """Include the exception chain and stack locations, never values or raw messages."""
    sections = []
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        frames = traceback.extract_tb(tb if tb is not None else error.__traceback__)
        locations = "\n".join(f"  {Path(frame.filename).name}:{frame.lineno} {frame.name}"
                              for frame in frames)
        sections.append(f"{type(error).__name__}\n{locations}")
        tb = None
        error = error.__cause__ or (None if error.__suppress_context__ else error.__context__)
    return "\nCausa anterior:\n".join(sections)
