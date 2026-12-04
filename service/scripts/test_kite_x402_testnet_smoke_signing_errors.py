"""Authorization construction failures must stop before a signed HTTP request."""

import io
import json
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

import requests

import kite_x402_client as client
import kite_x402_testnet_smoke as smoke


def response(status, **headers):
    result = requests.Response()
    result.status_code = status
    result.headers.update(headers)
    result._content = b'{}'
    return result


class SmokeSigningErrorTests(unittest.TestCase):
    def run_smoke(self, timeout, *, signed=False, signer_error=None, selected=True):
        payer, payee = '0x' + '11' * 20, '0x' + '22' * 20
        transaction = '0x' + '44' * 32
        resource = {'url': '/v1/tool'}
        requirements = {
            'scheme': 'exact', 'network': smoke.NETWORK, 'asset': smoke.ASSET,
            'amount': '1000', 'payTo': payee, 'maxTimeoutSeconds': timeout,
            'extra': {'name': 'pieUSD', 'version': '1'},
        }
        replies = [response(402, **{'PAYMENT-REQUIRED': client.b64_encode_json({
            'x402Version': 2, 'resource': resource, 'accepts': [requirements],
        })})]
        if signed:
            replies.append(response(200, **{'PAYMENT-RESPONSE': client.b64_encode_json({
                'success': True, 'network': smoke.NETWORK, 'transaction': transaction,
            })}))
        out, err = io.StringIO(), io.StringIO()
        with (
            patch.dict(os.environ, {'X402_PRIVATE_KEY': 'fixture-only'}),
            patch.object(smoke.Account, 'from_key', return_value=SimpleNamespace(address=payer)),
            patch.object(client.time, 'time', return_value=42),
            patch.object(client.secrets, 'token_bytes', return_value=b'\x77' * 32),
            patch.object(client, 'sign_authorization', return_value='synthetic-signature', side_effect=signer_error) as sign,
            patch.object(smoke, 'rpc_call', side_effect=['0x940', f'0x{1000:064x}']) as rpc,
            patch.object(smoke, 'reconcile', return_value={'status': 'confirmed', 'transaction': transaction}) as reconcile,
            patch.object(requests.Session, 'get', side_effect=replies) as send,
            patch.object(requests.Session, 'post') as post,
            patch.object(smoke.time, 'sleep') as sleep,
            redirect_stdout(out), redirect_stderr(err),
        ):
            status = smoke.main([
                '--url', 'http://127.0.0.1:8402/v1/tool', '--pay-to', payee,
                '--amount', '1000', '--expect-json', '{}',
            ])
        # 实际运行已有授权构造与序列化；密码学、账户和网络是 stub，不创建钱包或付款。
        self.assertEqual(send.call_count, 1 + int(signed))
        self.assertEqual(rpc.call_count, 1 + int(selected))
        self.assertEqual(sign.call_count, int(signed or signer_error is not None))
        self.assertEqual(reconcile.call_count, int(signed))
        post.assert_not_called()
        sleep.assert_not_called()
        self.assertNotIn('headers', send.call_args_list[0].kwargs)
        for call in send.call_args_list:
            self.assertFalse(call.kwargs['allow_redirects'])
        if signed:
            payment = client.b64_decode_json(send.call_args_list[1].kwargs['headers']['PAYMENT-SIGNATURE'])
            authorization = payment['payload']['authorization']
            self.assertEqual(payment['accepted'], requirements)
            self.assertEqual(payment['resource'], resource)
            self.assertEqual(authorization, {
                'from': payer, 'to': payee, 'value': '1000', 'validAfter': '0',
                'validBefore': str(42 + timeout), 'nonce': '0x' + '77' * 32,
            })
            self.assertEqual(payment['payload']['signature'], 'synthetic-signature')
            self.assertEqual(json.loads(err.getvalue().splitlines()[0])['nonce'], authorization['nonce'])
            self.assertEqual(json.loads(out.getvalue())['upstream_verified'], True)
        else:
            self.assertEqual(out.getvalue(), '')
            self.assertNotIn('signed_request', err.getvalue())
            self.assertNotIn('Reconcile this nonce', err.getvalue())
        for value in ('fixture-only', 'synthetic-signature', 'private-signer-detail'):
            self.assertNotIn(value, out.getvalue() + err.getvalue())
        return status, err.getvalue()

    def test_uint256_timeout_overflow_is_a_normal_error_before_signing(self):
        status, err = self.run_smoke(2**256)
        self.assertEqual(status, 1)
        self.assertIn('could not construct payment authorization; no signed request was sent', err)

    def test_current_time_plus_timeout_overflow_is_a_normal_error_before_signing(self):
        status, err = self.run_smoke(2**256 - 42)
        self.assertEqual(status, 1)
        self.assertIn('could not construct payment authorization; no signed request was sent', err)

    def test_signer_value_error_is_not_echoed_or_followed_by_a_signed_request(self):
        status, err = self.run_smoke(60, signer_error=ValueError('private-signer-detail fixture-only'))
        self.assertEqual(status, 1)
        self.assertIn('could not construct payment authorization; no signed request was sent', err)

    def test_valid_timeouts_keep_the_original_single_payment_and_maximum_expiry(self):
        for timeout in (1, 60, 2**256 - 43):
            with self.subTest(timeout=timeout):
                self.assertEqual(self.run_smoke(timeout, signed=True)[0], 0)

    def test_existing_nonpositive_or_noninteger_timeout_rejection_remains(self):
        for timeout in (0, -1, True, '60'):
            with self.subTest(timeout=timeout):
                status, err = self.run_smoke(timeout, selected=False)
                self.assertEqual(status, 1)
                self.assertIn('challenge does not offer the expected Kite testnet pieUSD payment', err)


if __name__ == '__main__':
    unittest.main()
