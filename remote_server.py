#!/usr/bin/env python3
"""Experimental single-client VISA bridge. Use only on a trusted host-only network."""
import argparse
import base64
import json
import socketserver
import time
import traceback
import logging
import usb.core
import pyvisa
from pyvisa import errors

MAX_LINE = 8 * 1024 * 1024
ERR = -1073807360

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        rm = pyvisa.ResourceManager("@py")
        sessions = {}
        next_id = 2
        try:
            while True:
                line = self.rfile.readline(MAX_LINE + 1)
                if not line or len(line) > MAX_LINE:
                    break
                q = {}
                start = time.monotonic_ns()
                try:
                    q = json.loads(line)
                    op = q["op"]
                    if op == "list":
                        result = {"resources": list(rm.list_resources("USB?*INSTR"))}
                    elif op == "open":
                        p = rm.open_resource(q["resource"])
                        p.timeout = self.server.io_timeout
                        p.read_termination = None
                        p.write_termination = None
                        sid = next_id
                        next_id += 1
                        sessions[sid] = p
                        result = {"session": sid, "timeout": p.timeout}
                    elif op == "close":
                        sessions.pop(q["session"]).close()
                        result = {}
                    else:
                        p = sessions[q["session"]]
                        if op == "write":
                            data = base64.b64decode(q["data"], validate=True)
                            result = {"actual": p.write_raw(data)}
                        elif op == "read":
                            count = int(q["count"])
                            if not 0 < count <= 1048576:
                                raise ValueError("invalid count")
                            data, status = p.visalib.read(p.session, count)
                            result = {"data": base64.b64encode(data).decode(), "actual": len(data), "status": int(status)}
                        elif op == "timeout":
                            p.timeout = int(q["value"])
                            result = {"timeout": p.timeout}
                        elif op == "clear":
                            p.clear()
                            result = {}
                        else:
                            raise ValueError("unsupported operation")
                    result.setdefault("status", 0)
                except errors.VisaIOError as exc:
                    result = {"status": int(exc.error_code), "error": str(exc), "traceback": traceback.format_exc()}
                except usb.core.USBTimeoutError as exc:
                    result = {"status": -1073807339, "error": str(exc), "traceback": traceback.format_exc()}
                except Exception as exc:
                    result = {"status": ERR, "error": str(exc), "traceback": traceback.format_exc()}
                record = {"start_ns": start, "end_ns": time.monotonic_ns(), "request": q, "response": result}
                with open(self.server.capture, "a", encoding="utf-8") as f:
                    f.write(json.dumps(record, separators=(",", ":")) + "\n")
                self.wfile.write(json.dumps(result, separators=(",", ":")).encode() + b"\n")
                self.wfile.flush()
        finally:
            for p in sessions.values():
                try:
                    p.close()
                except Exception:
                    pass
            rm.close()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5026)
    parser.add_argument("--capture", default="remote_capture.jsonl")
    parser.add_argument("--io-timeout", type=int, default=15000)
    parser.add_argument("--single-message-usbtmc", action="store_true")
    args = parser.parse_args()
    if args.single_message_usbtmc:
        from single_message_usbtmc import install
        logging.basicConfig(level=logging.DEBUG, format="%(asctime)s %(name)s %(message)s")
        install()
        print("Single-message USBTMC enabled", flush=True)
    if not 1 <= args.io_timeout <= 15000:
        parser.error("--io-timeout must be 1..15000 ms")
    with socketserver.TCPServer((args.bind, args.port), Handler) as server:
        server.capture = args.capture
        server.io_timeout = args.io_timeout
        print(f"Listening on {args.bind}:{args.port}", flush=True)
        server.serve_forever()

if __name__ == "__main__":
    main()
