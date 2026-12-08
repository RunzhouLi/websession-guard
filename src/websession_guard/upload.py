from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MultipartUpload:
    """One file for a multipart form upload; ``fields`` are plain form fields sent with it."""

    field: str
    filename: str
    content: bytes
    content_type: str = "application/octet-stream"
    fields: tuple[tuple[str, str], ...] = ()

    def multipart(self, boundary: str) -> bytes:
        plain = "".join(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{_quoted(name)}"\r\n\r\n'
            f"{value}\r\n"
            for name, value in self.fields
        )
        head = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{_quoted(self.field)}"; '
            f'filename="{_quoted(self.filename)}"\r\n'
            f"Content-Type: {self.content_type}\r\n\r\n"
        )
        return (plain + head).encode("utf-8") + self.content + f"\r\n--{boundary}--\r\n".encode()


def _quoted(value: str) -> str:
    """Escape a multipart name or filename the way browsers do (HTML form submission)."""

    return value.replace("\r", "%0D").replace("\n", "%0A").replace('"', "%22")
