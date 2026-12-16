"""Refuse virtual adapter requests from desktop processes started before the update."""
import json
import socket
import sys


def main():
    port, nonce = sys.argv[1:]
    with socket.create_connection(("127.0.0.1", int(port)), timeout=5) as conn:
        with conn.makefile("rb") as stream:
            conn.sendall(json.dumps({"hello": nonce}).encode() + b"\n")
            # Finish the old handshake so the previous panel can show a useful error.
            if stream.readline(65536):
                message = "All programs is disabled to protect VPN adapters. Exit and reopen the proxy for SOCKS5."
                conn.sendall(json.dumps({"error": message}).encode() + b"\n")


if __name__ == "__main__":
    main()

