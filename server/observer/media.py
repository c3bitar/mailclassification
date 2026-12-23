"""Bounded, offline PDF/image worker. No mailbox or model mounts."""
import io
import json
import os
from pathlib import Path
import resource
import socket
import subprocess
import sys
import tempfile
import time

SOCKET = "/run/media/scan.sock"
MAX_BYTES = 8 * 1024 * 1024
MAX_OUTPUT = 128 * 1024


def request(kind, data, timeout=38):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(timeout)
        client.connect(SOCKET)
        client.sendall(kind.encode() + data)
        client.shutdown(socket.SHUT_WR)
        with client.makefile("rb") as stream:
            return json.loads(stream.read(MAX_OUTPUT + 1))


def tool(*args, timeout=4, allowed=(0,)):
    # stdout goes to a bounded file on tmpfs, never to the journal.
    with tempfile.TemporaryFile() as out:
        p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=out,
                           stderr=subprocess.DEVNULL, timeout=timeout)
        if p.returncode not in allowed:
            raise ValueError("tool error")
        out.seek(0)
        return out.read(MAX_OUTPUT).decode("utf-8", "replace")


def extract(kind, data):
    from PIL import Image
    Image.MAX_IMAGE_PIXELS = 10_000_000
    resource.setrlimit(resource.RLIMIT_FSIZE, (12 << 20, 12 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (18, 19))
    text, codes, issues = [], [], []
    deadline = time.monotonic() + 32

    def picture(path):
        if time.monotonic() >= deadline:
            issues.append("image_timeout")
            return
        with Image.open(path) as source:
            if source.width * source.height > Image.MAX_IMAGE_PIXELS:
                raise ValueError("oversized image")
            if max(source.size) < 80:
                return
            source.thumbnail((1600, 1600))
            image = source.convert("L")
            image.save("sample.png")
        try:
            hits = tool("zbarimg", "-q", "--raw", "-Sdisable", "-Sqrcode.enable",
                        "sample.png", allowed=(0, 4), timeout=3)
            codes.extend(hits.splitlines()[:8])
        except (ValueError, subprocess.TimeoutExpired):
            issues.append("qr_unavailable")
        try:
            text.append(tool("tesseract", "sample.png", "stdout", "-l", "por+eng",
                             "--psm", "11", timeout=11))
        except (ValueError, subprocess.TimeoutExpired):
            issues.append("ocr_unavailable")

    if kind == b"P":
        Path("doc.pdf").write_bytes(data)
        try:
            info = tool("pdfinfo", "doc.pdf")
            pages = int(next(line.split()[-1] for line in info.splitlines()
                             if line.startswith("Pages:")))
            if pages > 2:
                issues.append("pdf_truncated")
        except (ValueError, StopIteration, subprocess.TimeoutExpired):
            return {"text": "", "qr": [], "issues": ["pdf_locked_or_invalid"]}
        for command in [("pdftotext", "-f", "1", "-l", "2", "doc.pdf", "-"),
                        ("pdfinfo", "-f", "1", "-l", "2", "-url", "doc.pdf")]:
            try:
                text.append(tool(*command))
            except (ValueError, subprocess.TimeoutExpired):
                issues.append("pdf_text_incomplete")
        for page in range(1, min(2, pages) + 1):
            try:
                tool("pdftoppm", "-f", str(page), "-l", str(page), "-scale-to", "1250",
                     "-singlefile", "-png", "doc.pdf", "page", timeout=4)
                picture("page.png")
            except (ValueError, OSError, subprocess.TimeoutExpired):
                issues.append("pdf_image_incomplete")
    elif kind == b"I":
        picture(io.BytesIO(data))
    else:
        raise ValueError("invalid media")
    return {"text": " ".join(text)[:16000], "qr": [s[:1024] for s in codes[:8]],
            "issues": sorted(set(issues))}


def serve():
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(SOCKET)
        os.chmod(SOCKET, 0o600)
        server.listen(2)
        while True:
            client, _ = server.accept()
            with client:
                client.settimeout(5)
                try:
                    with client.makefile("rb") as fp:
                        data = fp.read(MAX_BYTES + 2)
                    if not 1 < len(data) <= MAX_BYTES + 1:
                        continue
                    with tempfile.TemporaryDirectory() as d:
                        output = subprocess.run([sys.executable, "-B", os.path.abspath(__file__), "one"],
                                                cwd=d, input=data, stdout=subprocess.PIPE,
                                                stderr=subprocess.DEVNULL, timeout=36, check=True)
                    if len(output.stdout) <= MAX_OUTPUT:
                        client.sendall(output.stdout)
                except (OSError, subprocess.SubprocessError):
                    pass


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] == ["one"]:
        try:
            print(json.dumps(extract(sys.stdin.buffer.read(1), sys.stdin.buffer.read(MAX_BYTES)),
                             ensure_ascii=False))
        except Exception:
            print('{"text":"","qr":[],"issues":["media_unreadable"]}')
    else:
        serve()
