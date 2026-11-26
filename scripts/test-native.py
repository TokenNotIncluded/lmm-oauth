#!/usr/bin/env python3
"""Exercise native PKCE, rotating account credentials and the zcalld ABI on loopback TLS."""

import argparse
import base64
import hashlib
import json
import os
import pathlib
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def encode(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


GROUP = encode(b"fixture-group")
MODEL = "upstream-model"
REFERENCE_MODEL = "openai/Gpt_6.1_SOL"
ROUTE = f"lmm:{GROUP}:{encode(MODEL.encode())}"
SCOPES = f"catalog:read balance:read usage:read models:invoke group:{GROUP}"


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def reply(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        issuer = self.server.issuer
        resource = issuer + "/api/oauth2"
        if self.path == "/.well-known/oauth-authorization-server":
            return self.reply(200, {
                "issuer": issuer,
                "authorization_endpoint": resource + "/authorize",
                "token_endpoint": resource + "/token",
                "revocation_endpoint": resource + "/revoke",
                "authorization_response_iss_parameter_supported": True,
                "code_challenge_methods_supported": ["S256"],
                "response_types_supported": ["code"],
                "lmm_client_ids_supported": ["lmm-zcalld"] if self.server.enabled else ["lmm-opencode"],
            })
        if self.path == "/.well-known/oauth-protected-resource/api/oauth2":
            return self.reply(200, {"resource": resource, "authorization_servers": [issuer]})
        if self.path == "/api/oauth2/catalog" and self.headers.get("Authorization") == "Bearer lmm_at_rotated":
            return self.reply(200, {
                "schema_version": 1,
                "resource": resource,
                "models": [
                    {"id": ROUTE, "group_id": GROUP, "upstream_model": MODEL, "apis": ["openai-completions"],
                     "metadata": {"context_window": 101, "gateway_max_output_tokens": 24}},
                    {"id": f"lmm:{GROUP}:{encode(REFERENCE_MODEL.encode())}", "group_id": GROUP,
                     "upstream_model": REFERENCE_MODEL, "apis": ["openai-completions"]},
                ],
            })
        return self.reply(403, {})

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/api/oauth2/token":
            form = urllib.parse.parse_qs(body.decode())
            if form.get("client_id") != ["lmm-zcalld"] or form.get("resource") != [self.server.issuer + "/api/oauth2"]:
                return self.reply(403, {})
            if form.get("grant_type") == ["authorization_code"]:
                valid = (
                    form.get("code") == ["fixture-code"]
                    and form.get("redirect_uri") == [self.server.callback]
                    and encode(hashlib.sha256(form.get("code_verifier", [""])[0].encode()).digest())
                    == self.server.challenge
                )
                if valid:
                    return self.reply(200, {
                        "token_type": "Bearer", "access_token": "lmm_at_initial",
                        "refresh_token": "lmm_rt_initial", "expires_in": 1, "scope": SCOPES,
                    })
            if form.get("grant_type") == ["refresh_token"] and form.get("refresh_token") == ["lmm_rt_initial"]:
                self.server.refresh += 1
                return self.reply(200, {
                    "token_type": "Bearer", "access_token": "lmm_at_rotated",
                    "refresh_token": "lmm_rt_rotated", "expires_in": 3600,
                })
            return self.reply(403, {})
        if (
            self.path == "/v1/chat/completions"
            and self.headers.get("Authorization") == "Bearer lmm_at_rotated"
            and self.headers.get("X-LMM-Group") == GROUP
            and json.loads(body).get("model") == MODEL
        ):
            self.server.generations += 1
            self.server.output_tokens.append(json.loads(body).get("max_tokens"))
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            event = {"id": "local", "model": MODEL, "object": "chat.completion.chunk",
                     "choices": [{"index": 0, "delta": {"content": "fixture"}, "finish_reason": None}]}
            for chunk in [f"data: {json.dumps(event)}\n\n".encode(), b"data: [DONE]\n\n"]:
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            return
        return self.reply(403, {})


def tls_files(root):
    def openssl(*arguments):
        subprocess.run(["openssl", *arguments], cwd=root, check=True, capture_output=True)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=LMM Fixture CA", "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-keyout", "server.key",
            "-out", "server.csr")
    (root / "extensions").write_text("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-days", "1", "-extfile", "extensions", "-out", "server.pem")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root / "server.pem", root / "server.key")
    return context


def sign_in(binary, accounts_dir, upstream, env):
    command = [binary, "login", str(accounts_dir), "fixture", upstream.issuer]
    refused = subprocess.run(command, capture_output=True, text=True, timeout=20, env=env)
    assert refused.returncode and "has not enabled the lmm-zcalld" in refused.stderr, refused.stderr
    assert not accounts_dir.exists()
    upstream.enabled = True
    login = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    try:
        authorization = urllib.parse.urlparse(login.stdout.readline() and login.stdout.readline().strip())
        query = urllib.parse.parse_qs(authorization.query)
        assert query["code_challenge_method"] == ["S256"]
        assert query["client_id"] == ["lmm-zcalld"]
        upstream.callback = query["redirect_uri"][0]
        upstream.challenge = query["code_challenge"][0]
        callback = urllib.parse.urlencode({
            "state": query["state"][0], "iss": upstream.issuer, "code": "fixture-code",
        })
        with urllib.request.urlopen(upstream.callback + "?" + callback, timeout=10) as response:
            assert response.status == 200
        _, error = login.communicate(timeout=20)
        assert login.returncode == 0, error
    finally:
        if login.poll() is None:
            login.kill()
            login.wait()


def gateway(args, upstream, root, accounts_dir, env):
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
    config = root / "gateway.conf"
    plugin_cfg = root / "plugin.json"
    plugin_cfg.write_text(json.dumps({"issuer": upstream.issuer, "accounts_dir": str(accounts_dir)}))
    config.write_text(
        f"[server]\nlisten = 127.0.0.1:{port}\nunix_socket = none\n"
        f"[plugin lmm-oauth]\npath = {pathlib.Path(args.plugin).resolve()}\n"
        f"provider_id = lmm-oauth\nconfig_file = {plugin_cfg}\n"
        f"[provider demo]\nbase_url = {upstream.issuer}/v1\nprotocol = chat\n"
        f"plugin = lmm-oauth\nplugin_account = fixture\n"
        f"[route fixture]\nprovider = demo\nmodel = {ROUTE}\n"
        f"[route bad]\nprovider = demo\nmodel = lmm:{GROUP}:unknown\n"
    )
    with subprocess.Popen([args.zcalld, "serve", "--config", str(config)], stderr=subprocess.PIPE, env=env) as proc:
        try:
            base = f"http://127.0.0.1:{port}"
            for _ in range(100):
                if proc.poll() is not None:
                    raise AssertionError(proc.stderr.read().decode())
                try:
                    with urllib.request.urlopen(base + "/healthz", timeout=1):
                        break
                except urllib.error.URLError:
                    time.sleep(0.05)
            else:
                raise AssertionError("gateway did not start")
            for model, status, limit in [("fixture", 200, 32), ("fixture", 200, 16), ("bad", 502, 32)]:
                body = json.dumps({"model": model, "messages": [{"role": "user", "content": "hello"}],
                                   "stream": True, "max_tokens": limit}).encode()
                request = urllib.request.Request(base + "/v1/chat/completions", body, {"Content-Type": "application/json"})
                try:
                    response = urllib.request.urlopen(request, timeout=15)
                except urllib.error.HTTPError as error:
                    response = error
                with response:
                    payload = response.read()
                    assert response.status == status, (response.status, payload)
                if status == 200:
                    assert b"fixture" in payload and b"[DONE]" in payload, payload
        finally:
            proc.terminate()
    assert upstream.generations == 2
    assert upstream.output_tokens == [24, 16], upstream.output_tokens


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--plugin", required=True)
    parser.add_argument("--zcalld", required=True)
    parser.add_argument("--auth", required=True)
    parser.add_argument("--require-models-dev", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="lmm-oauth-native-") as directory, ThreadingHTTPServer(("127.0.0.1", 0), Upstream) as upstream:
        root = pathlib.Path(directory)
        context = tls_files(root)
        upstream.socket = context.wrap_socket(upstream.socket, server_side=True)
        upstream.issuer = f"https://localhost:{upstream.server_port}"
        upstream.enabled = False
        upstream.refresh = upstream.generations = 0
        upstream.output_tokens = []
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        roots = root / "ca.pem"
        if args.require_models_dev:
            bundle = root / "combined-ca.pem"
            system_roots = pathlib.Path(ssl.get_default_verify_paths().cafile)
            bundle.write_bytes(system_roots.read_bytes() + b"\n" + roots.read_bytes())
            roots = bundle
        env = dict(os.environ, SSL_CERT_FILE=str(roots))
        try:
            accounts_dir = root / "accounts"
            sign_in(args.auth, accounts_dir, upstream, env)
            catalog = subprocess.run(
                [args.auth, "catalog", str(accounts_dir), "fixture", upstream.issuer],
                capture_output=True, check=True, env=env, timeout=20,
            )
            first, reference = json.loads(catalog.stdout)["models"]
            assert first["id"] == ROUTE
            assert first["metadata"]["context_window"] == 50
            assert first["metadata"]["max_context_window"] == 101
            if args.require_models_dev:
                assert reference["upstream_model"] == REFERENCE_MODEL
                metadata = reference["metadata"]
                assert metadata["models_dev_id"] == "openai/gpt-6.1-sol", metadata
                assert metadata["models_dev_match"] == "normalized", metadata
                assert metadata["context_window"] == metadata["max_context_window"] // 2, metadata
            gateway(args, upstream, root, accounts_dir, env)
            assert upstream.refresh == 1
        finally:
            upstream.shutdown()
    print("Validated native discovery refusal, PKCE, rotation, authorized catalog and zcalld relay over local TLS.")


if __name__ == "__main__":
    main()
