#!/usr/bin/env python3
# Приём данных по TLS с заданным MSS.
# MSS (TCP_MAXSEG) ограничивает размер сегментов и в нашу сторону (его объявляем серверу), и от нас.
# Если с MSS по умолчанию передача встаёт, а с меньшим идёт — на пути «чёрная дыра» MTU:
# большие пакеты теряются, а ICMP «need fragmentation» до отправителя не доходит.
#
#   mss_probe.py имя ip порт путь mss байт [таймаут]
#   mss 0 — по умолчанию (как у обычного клиента)
# Подбор MSS для приёма выполняется на Linux.
# Печатает одну строку:
#   ok <байт> <мс> <код HTTP> <mss: pre|-> — передача прошла
#   short <байт> <мс> <код HTTP> <mss> — получено меньше запрошенного объёма
#   stall <байт> <этап>           — данные перестали идти (этап: tls — рукопожатие, send — отправка, recv — приём)
#   err <этап> <сообщение>        — соединение не установлено или оборвано
import socket
import ssl
import sys
import time

name, ip, port, path, mss, size = sys.argv[1:7]
port, mss, size = int(port), int(mss), int(size)
stall = float(sys.argv[7]) if len(sys.argv) > 7 else 6.0
started = time.monotonic()
received = 0
stage = "tcp"
mss_mode = "-"
try:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        if mss:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, mss)
            mss_mode = "pre"
        conn.settimeout(stall)
        conn.connect((ip, port))
        stage = "tls"
        with ssl.create_default_context().wrap_socket(conn, server_hostname=name) as stream:
            authority = name if port == 443 else f"{name}:{port}"
            request = (
                f"GET {path} HTTP/1.1\r\nHost: {authority}\r\nRange: bytes=0-{size - 1}\r\n"
                "User-Agent: ringo-audit\r\nConnection: close\r\n\r\n"
            )
            stage = "send"
            stream.sendall(request.encode())
            stage = "recv"
            header = b""
            while b"\r\n\r\n" not in header and len(header) < 65536:
                chunk = stream.recv(4096)
                if not chunk:
                    break
                header += chunk
            header, _, body = header.partition(b"\r\n\r\n")
            parts = header.split(b" ", 2)
            code = parts[1] if len(parts) > 1 and header.startswith(b"HTTP/") else b"000"
            received = len(body)
            if code in (b"200", b"206"):
                while received < size:
                    chunk = stream.recv(min(size - received, 65536))
                    if not chunk:
                        break
                    received += len(chunk)
            status = "ok" if received >= size and code in (b"200", b"206") else "short"
            ms = int((time.monotonic() - started) * 1000)
            print(f"{status} {received} {ms} {code.decode(errors='replace')} {mss_mode}")
except socket.timeout:
    print(f"stall {received} {stage}")
except OSError as error:
    print(f"err {stage} {str(error).replace(chr(10), ' ')[:120]}")
