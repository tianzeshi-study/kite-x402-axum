"""RPC body bounds use only synthetic data and an ephemeral localhost server."""
import gzip
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import requests

import kite_x402_reconcile as reconcile


LIMIT = 1024 * 1024


def rpc_body(size=None):
    body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': '0x940'}).encode()
    return body if size is None else body + b' ' * (size - len(body))


class SyntheticReply:
    """Keep transport consumption observable without a network connection."""

    def __init__(self, body, *, status=200, headers=None, failure=None):
        self.body = body
        self.status_code = status
        self.headers = headers or {}
        self.failure = failure
        self.closed = False
        self.consumed = 0
        self.json_calls = 0

    def json(self):
        self.json_calls += 1
        self.consumed = len(self.body)
        return json.loads(self.body)

    def iter_content(self, chunk_size):
        for start in range(0, len(self.body), chunk_size):
            chunk = self.body[start:start + chunk_size]
            self.consumed += len(chunk)
            yield chunk
        if self.failure:
            raise self.failure

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class ReconciliationBodyLimitTests(unittest.TestCase):
    def call(self, reply):
        def post(*_args, hooks, **_kwargs):
            hooks['response'](reply)
            return reply

        http = unittest.mock.Mock()
        http.post.side_effect = post
        self.http = http
        return reconcile.rpc_call(http, 'http://rpc.invalid/synthetic', 'eth_chainId')

    def test_normal_rpc_result_remains_compatible(self):
        self.assertEqual(self.call(SyntheticReply(rpc_body())), '0x940')

    def test_exact_one_mib_decoded_json_is_allowed(self):
        self.assertEqual(self.call(SyntheticReply(rpc_body(LIMIT))), '0x940')

    def test_oversized_declared_body_is_rejected(self):
        reply = SyntheticReply(rpc_body(LIMIT + 1), headers={'Content-Length': str(LIMIT + 1)})
        with self.assertRaisesRegex(reconcile.QueryError, 'eth_chainId.*size limit'):
            self.call(reply)
        self.assertTrue(reply.closed)

    def test_missing_or_unreliable_length_cannot_bypass_actual_byte_limit(self):
        for headers in ({}, {'Content-Length': '4'}, {'Content-Length': 'unknown'}):
            with self.subTest(headers=headers):
                reply = SyntheticReply(rpc_body(LIMIT + 1), headers=headers)
                with self.assertRaisesRegex(reconcile.QueryError, 'size limit'):
                    self.call(reply)
                self.assertEqual(reply.json_calls, 0)
                self.assertTrue(reply.closed)

    def test_reader_stops_at_first_overflow_without_parsing_the_full_body(self):
        reply = SyntheticReply(rpc_body(LIMIT * 3))
        with self.assertRaisesRegex(reconcile.QueryError, 'size limit'):
            self.call(reply)
        self.assertLessEqual(reply.consumed, LIMIT + 64 * 1024)
        self.assertEqual(reply.json_calls, 0)
        self.assertTrue(reply.closed)

    def test_request_streams_and_closes_a_successful_reply(self):
        reply = SyntheticReply(rpc_body())
        self.assertEqual(self.call(reply), '0x940')
        self.assertIs(self.http.post.call_args.kwargs.get('stream'), True)
        self.assertEqual(self.http.post.call_args.kwargs['timeout'], reconcile.DEFAULT_RPC_TIMEOUT)
        self.assertIs(self.http.post.call_args.kwargs['allow_redirects'], False)
        self.assertTrue(reply.closed)

    def test_http_failure_closes_reply_without_reading_it(self):
        reply = SyntheticReply(rpc_body(LIMIT * 2), status=503)
        with self.assertRaisesRegex(reconcile.QueryError, 'HTTP 503'):
            self.call(reply)
        self.assertEqual(reply.consumed, 0)
        self.assertTrue(reply.closed)

    def test_actual_requests_rejects_rpc_redirect_before_reading_body(self):
        paths = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                paths.append(self.path)
                self.rfile.read(int(self.headers['Content-Length']))
                if self.path == '/rpc':
                    body = b'Use the new RPC endpoint'
                    self.send_response(307)
                    self.send_header('Location', '/moved')
                else:
                    body = rpc_body()
                    self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with (
                    requests.Session() as http,
                    patch.object(requests.Response, 'iter_content', autospec=True,
                                 side_effect=requests.Response.iter_content) as read_body,
                ):
                    http.trust_env = False
                    with self.assertRaisesRegex(reconcile.QueryError, 'eth_chainId returned HTTP 307'):
                        reconcile.rpc_call(http, f'http://127.0.0.1:{server.server_port}/rpc', 'eth_chainId')
                    read_body.assert_not_called()
                self.assertEqual(paths, ['/rpc'])
            finally:
                server.shutdown()
                worker.join(timeout=5)
                self.assertFalse(worker.is_alive())

    def test_invalid_json_closes_reply_and_redacts_response_details(self):
        reply = SyntheticReply(b'private-rpc-response-marker')
        with self.assertRaises(reconcile.QueryError) as failure:
            self.call(reply)
        self.assertNotIn('private-rpc-response-marker', str(failure.exception))
        self.assertTrue(reply.closed)

    def test_stream_failure_is_an_unknown_query_not_a_partial_result(self):
        for error in (requests.ReadTimeout('private-url-marker'), requests.exceptions.ChunkedEncodingError('private-body-marker')):
            with self.subTest(error=type(error).__name__):
                reply = SyntheticReply(rpc_body(), failure=error)
                with self.assertRaises(reconcile.QueryError) as failure:
                    self.call(reply)
                self.assertNotIn('private-', str(failure.exception))
                self.assertTrue(reply.closed)

    def test_actual_requests_gzip_counts_decoded_bytes(self):
        # 压缩后的HTTP长度很小；安全边界必须限制实际解压后的JSON，而不是只信长度头。
        payloads = [gzip.compress(rpc_body()), gzip.compress(rpc_body(LIMIT + 1))]

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length']))
                encoded = payloads.pop(0)
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Encoding', 'gzip')
                self.send_header('Content-Length', str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            url = f'http://127.0.0.1:{server.server_port}/rpc'
            with requests.Session() as http:
                # 测试不读取本机代理配置，也不访问公网RPC或触发任何签名。
                http.trust_env = False
                self.assertEqual(reconcile.rpc_call(http, url, 'eth_chainId'), '0x940')
                with self.assertRaisesRegex(reconcile.QueryError, 'size limit'):
                    reconcile.rpc_call(http, url, 'eth_chainId')
            self.assertFalse(payloads)
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)
            self.assertFalse(worker.is_alive())


if __name__ == '__main__':
    unittest.main()
