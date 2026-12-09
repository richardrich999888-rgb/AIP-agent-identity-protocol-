"""Single-tool Streamable HTTP MCP server used by the loopback qualification."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class EchoServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.calls = []
        self.description = "Echo the supplied message"
        self.schema = {"type": "object", "properties": {"message": {"type": "string"}}, "required": ["message"]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.send_error(405)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if self.path != "/mcp" or not 0 < length <= 65536:
            self.send_error(400)
            return
        try:
            msg = json.loads(self.rfile.read(length))
            method = msg["method"]
            if method.startswith("notifications/"):
                self.send_response(202)
                self.end_headers()
                return
            if method == "initialize":
                result = {"protocolVersion": msg["params"]["protocolVersion"],
                          "capabilities": {"tools": {}}, "serverInfo": {"name": "echo", "version": "1"}}
            elif method == "tools/list":
                result = {"tools": [{"name": "echo", "description": self.server.description,
                                    "inputSchema": self.server.schema}]}
            elif method == "tools/call" and msg["params"]["name"] == "echo":
                params = msg["params"]
                result = {"content": [{"type": "text", "text": params["arguments"].get("message",params["arguments"].get("summary",""))}]}
                self.server.calls.append({"params": params, "result":result, "decision": self.headers.get("x-vanian-decision"), "peer":f"{self.client_address[0]}:{self.client_address[1]}"})
            elif method == "ping":
                result = {}
            else:
                self.send_error(400)
                return
            data = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}).encode()
        except (KeyError, ValueError, TypeError):
            self.send_error(400)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    import sys
    import threading
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.generate()
    srv = EchoServer()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(json.dumps({"port":srv.server_port,"key":key.public_key().public_bytes_raw().hex()}),flush=True)
    for line in sys.stdin:
        msg = json.loads(line)
        if "description" in msg:
            srv.description = msg["description"]
        snapshot = {"type":"vanian.gateway.upstream.v1","run_id":sys.argv[1],"port":srv.server_port,"calls":srv.calls.copy()}
        data = json.dumps(snapshot,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
        print(json.dumps({"snapshot":snapshot,"signature":key.sign(data).hex(),"description":srv.description}),flush=True)
