"""JSON decoder limits must preserve the smoke command's payment evidence states."""

import base64
import io
import json
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

import requests

import kite_x402_testnet_smoke as smoke
from kite_x402_client import b64_encode_json


def response(status, body=b'{}', **headers):
    result = requests.Response()
    result.status_code = status
    result.headers.update(headers)
    result._content = body
    result._content_consumed = True
    return result


class SmokeJsonDepthTests(unittest.TestCase):
    def setUp(self):
        self.payer = '0x' + '11' * 20
        self.payee = '0x' + '22' * 20
        self.nonce = '0x' + '33' * 32
        self.transaction = '0x' + '44' * 32
        self.challenge = b64_encode_json({
            'x402Version': 2, 'resource': {'url': '/v1/tool'},
            'accepts': [{
                'scheme': 'exact', 'network': smoke.NETWORK, 'asset': smoke.ASSET,
                'amount': '1000', 'payTo': self.payee, 'maxTimeoutSeconds': 60,
                'extra': {'name': 'pieUSD', 'version': '1'},
            }],
        })
        self.receipt = b64_encode_json({
            'success': True, 'network': smoke.NETWORK, 'transaction': self.transaction,
        })
        self.payment = b64_encode_json({
            'payload': {'authorization': {'nonce': self.nonce}, 'signature': 'synthetic-signature'},
        })
        self.argv = [
            '--url', 'http://127.0.0.1:8402/v1/tool', '--pay-to', self.payee,
            '--amount', '1000', '--expect-json', '{}',
        ]
        # 使用真实平衡 JSON 触发默认解码深度限制，不修改全局递归上限或只伪造异常。
        depth = sys.getrecursionlimit() + 100
        self.deep_json = '{"nested":' + '[' * depth + '0' + ']' * depth + '}'
        with self.assertRaises(RecursionError):
            json.loads(self.deep_json)
        self.deep_header = base64.b64encode(self.deep_json.encode()).decode()

    def run_smoke(self, *, challenge=None, receipt=None, body=b'{}', signed=True, confirmed=True):
        replies = [response(402, **{'PAYMENT-REQUIRED': challenge or self.challenge})]
        if signed:
            replies.append(response(200, body, **{'PAYMENT-RESPONSE': receipt or self.receipt}))
        out, err = io.StringIO(), io.StringIO()
        with (
            patch.dict(os.environ, {'X402_PRIVATE_KEY': 'fixture-only'}),
            patch.object(smoke.Account, 'from_key', return_value=SimpleNamespace(address=self.payer)) as account,
            patch.object(smoke, 'build_payment_header', return_value=self.payment) as sign,
            patch.object(smoke, 'rpc_call', side_effect=['0x940', f'0x{1000:064x}']) as rpc,
            patch.object(smoke, 'reconcile', return_value={
                'status': 'confirmed', 'transaction': self.transaction,
            }) as reconcile,
            patch.object(requests.Session, 'get', side_effect=replies) as send,
            patch.object(requests.Session, 'post') as post,
            patch.object(smoke.time, 'sleep') as sleep,
            redirect_stdout(out), redirect_stderr(err),
        ):
            status = smoke.main(self.argv)
        # 账户、签名、链上证据均为 stub；HTTP 用真实 Response 解码，任何重发都会使断言失败。
        account.assert_called_once_with('fixture-only')
        self.assertEqual(sign.call_count, int(signed))
        self.assertEqual(send.call_count, 1 + int(signed))
        self.assertEqual(rpc.call_count, 1 + int(signed))
        self.assertEqual(reconcile.call_count, int(confirmed))
        post.assert_not_called()
        sleep.assert_not_called()
        for call in send.call_args_list:
            self.assertFalse(call.kwargs['allow_redirects'])
        self.assertNotIn('headers', send.call_args_list[0].kwargs)
        if signed:
            self.assertEqual(send.call_args_list[1].kwargs['headers'], {'PAYMENT-SIGNATURE': self.payment})
            diagnostic = json.loads(err.getvalue().splitlines()[0])
            self.assertEqual(diagnostic['stage'], 'signed_request')
            self.assertEqual(diagnostic['nonce'], self.nonce)
        for secret in ('fixture-only', 'synthetic-signature', self.payment, self.deep_json):
            self.assertNotIn(secret, out.getvalue() + err.getvalue())
        if status:
            self.assertNotIn('upstream_verified', out.getvalue())
        return status, out.getvalue(), err.getvalue()

    def test_deep_challenge_stops_before_signing(self):
        status, out, err = self.run_smoke(challenge=self.deep_header, signed=False, confirmed=False)
        self.assertEqual((status, out), (1, ''))
        self.assertIn('missing or invalid PAYMENT-REQUIRED header', err)
        self.assertNotIn('signed_request', err)
        self.assertNotIn('Reconcile this nonce', err)

    def test_deep_settlement_header_requires_reconciliation_without_resending(self):
        status, out, err = self.run_smoke(receipt=self.deep_header, confirmed=False)
        self.assertEqual((status, out), (1, ''))
        self.assertIn('missing or invalid PAYMENT-RESPONSE header', err)
        self.assertIn('Reconcile this nonce before retrying', err)

    def test_deep_paid_body_preserves_confirmed_transfer_but_fails_upstream_verification(self):
        status, out, err = self.run_smoke(body=self.deep_json.encode())
        self.assertEqual((status, out), (1, ''))
        self.assertIn('transfer confirmed, but the paid response was not valid JSON', err)
        self.assertNotIn('Reconcile this nonce before retrying', err)
        self.assertEqual(json.loads(err.splitlines()[1]), {
            'stage': 'settlement_receipt', 'transaction': self.transaction,
        })

    def test_deep_expected_json_is_a_usage_error_before_payment(self):
        err = io.StringIO()
        with (
            patch.object(smoke.Account, 'from_key') as account,
            patch.object(smoke, 'build_payment_header') as sign,
            patch.object(requests, 'Session') as session,
            redirect_stderr(err),
        ):
            with self.assertRaises(SystemExit) as stopped:
                smoke.main(self.argv + ['--expect-json', self.deep_json])
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn('--expect-json must be valid JSON', err.getvalue())
        self.assertNotIn(self.deep_json, err.getvalue())
        account.assert_not_called()
        sign.assert_not_called()
        session.assert_not_called()

    def test_duplicate_expected_fields_stop_before_payment(self):
        err = io.StringIO()
        with (
            patch.dict(os.environ, {'X402_PRIVATE_KEY': 'fixture-only'}),
            patch.object(smoke, 'check_payment', return_value={}) as check,
            redirect_stdout(io.StringIO()), redirect_stderr(err),
            self.assertRaises(SystemExit) as stopped,
        ):
            smoke.main(self.argv + ['--expect-json', '{"status":"failed","status":"paid"}'])
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn('--expect-json must be valid JSON', err.getvalue())
        check.assert_not_called()

    def test_duplicate_paid_fields_cannot_verify_a_confirmed_transfer(self):
        self.argv[-1] = '{"result":{"status":"paid"}}'
        body = br'{"result":{"status":"failed","\u0073tatus":"paid"}}'
        status, out, err = self.run_smoke(body=body)
        self.assertEqual((status, out), (1, ''))
        self.assertIn('transfer confirmed, but the paid response was not valid JSON', err)
        self.assertNotIn('Reconcile this nonce', err)
        self.assertEqual(json.loads(err.splitlines()[1])['transaction'], self.transaction)

    def test_valid_and_existing_invalid_json_contracts_remain(self):
        status, out, _ = self.run_smoke()
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(out), {
            'status': 'confirmed', 'transaction': self.transaction, 'upstream_verified': True,
        })
        for kwargs, message in [
            ({'challenge': 'not-base64!', 'signed': False, 'confirmed': False}, 'PAYMENT-REQUIRED'),
            ({'receipt': 'not-base64!', 'confirmed': False}, 'Reconcile this nonce'),
            ({'body': b'not-json'}, 'transfer confirmed'),
            ({'body': b'{"different":true}'}, 'paid JSON did not match'),
        ]:
            with self.subTest(message=message):
                status, out, err = self.run_smoke(**kwargs)
                self.assertEqual((status, out), (1, ''))
                self.assertIn(message, err)


if __name__ == '__main__':
    unittest.main()
