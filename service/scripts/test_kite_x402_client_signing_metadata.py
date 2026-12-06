"""Invalid remote signing metadata must stop before the typed-data signing call."""

import copy
import io
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

import requests
from eth_account import Account

import kite_x402_client as client


NOW = 1_700_000_000


def response(status, **headers):
    result = requests.Response()
    result.status_code = status
    result.headers.update(headers)
    result.raw = io.BytesIO(b"{}")
    return result


class SigningMetadataTests(unittest.TestCase):
    def setUp(self):
        self.requirements = {
            "scheme": "exact", "network": "eip155:2368",
            "asset": client.NETWORKS["eip155:2368"][0], "amount": "1000",
            "payTo": "0x" + "22" * 20, "maxTimeoutSeconds": 60,
            "extra": {"name": "pieUSD", "version": "1"},
        }

    def run_client(self, requirements, *, quote_only=False):
        challenge = response(402, **{"PAYMENT-REQUIRED": client.b64_encode_json({"x402Version":2, "accepts":[requirements]})})
        settled = response(200, **{"PAYMENT-RESPONSE": client.b64_encode_json({
            "success":True, "network":requirements["network"], "transaction":"0x"+"42"*32
        })})
        args = ["kite_x402_client.py", "--url", "http://localhost/v1/example", "--max-usd", "0"]
        if quote_only: args.append("--quote-only")
        errors, output = io.StringIO(), io.StringIO()
        with (
            patch.object(sys,"argv",args),
            patch.dict(os.environ,{"X402_PRIVATE_KEY":"fixture"}),
            patch.object(Account,"from_key",return_value=SimpleNamespace(address="0x"+"11"*20)) as account,
            patch.object(Account,"sign_typed_data",return_value=SimpleNamespace(signature=b"s"*65)) as sign,
            patch.object(client.time,"time",return_value=NOW),
            patch.object(client.secrets,"token_bytes",return_value=b"n"*32),
            patch.object(requests,"request",side_effect=[challenge,settled]) as send,
            redirect_stderr(errors), redirect_stdout(output),
        ):
            status = client.main()
        # 仅mock实际密码学调用/账户加载；真实执行客户端的授权构造、校验和头部序列化。
        return status, errors.getvalue(), output.getvalue(), account, sign, send

    def assert_rejected_before_signing(self, requirements, field):
        status, errors, _, _, sign, send = self.run_client(requirements)
        self.assertEqual(status,1)
        self.assertIn(field,errors)
        self.assertIn("no payment was signed",errors)
        self.assertNotIn("fixture",errors)
        self.assertNotIn("To reconcile this authorization:",errors)
        sign.assert_not_called()
        send.assert_called_once()

    def test_invalid_timeout_types_and_values_never_reach_signing(self):
        for value in [None,True,False,"60",1.5,-1,0,[],{},float("inf"),float("nan")]:
            with self.subTest(timeout=value):
                requirements=copy.deepcopy(self.requirements)
                requirements["maxTimeoutSeconds"]=value
                self.assert_rejected_before_signing(requirements,"maxTimeoutSeconds")

    def test_non_object_domain_metadata_never_reaches_signing(self):
        for extra in [None,[],["name"],True,"domain"]:
            with self.subTest(extra=extra):
                requirements=copy.deepcopy(self.requirements)
                requirements["extra"]=extra
                self.assert_rejected_before_signing(requirements,"extra")

    def test_domain_name_and_version_must_remain_nonempty_strings(self):
        for field in ["name","version"]:
            for value in [None,"",1,True,["domain"],{"domain":"value"}]:
                with self.subTest(field=field,value=value):
                    requirements=copy.deepcopy(self.requirements)
                    requirements["extra"][field]=value
                    self.assert_rejected_before_signing(requirements,"extra")

    def test_chain_and_expiry_overflow_never_reach_signing(self):
        chain=copy.deepcopy(self.requirements)
        chain["network"]="eip155:"+str(1<<256)
        expiry=copy.deepcopy(self.requirements)
        expiry["maxTimeoutSeconds"]=(1<<256)-NOW
        for requirements, field in [(chain,"chain"),(expiry,"maxTimeoutSeconds")]:
            with self.subTest(field=field):
                self.assert_rejected_before_signing(requirements,field)

    def test_valid_whole_seconds_defaults_and_domain_bytes_are_preserved(self):
        for seconds in [None,1,60,60.0,(1<<256)-1-NOW]:
            with self.subTest(seconds=seconds):
                requirements=copy.deepcopy(self.requirements)
                if seconds is None: requirements.pop("maxTimeoutSeconds")
                else: requirements["maxTimeoutSeconds"]=seconds
                requirements["extra"]={"name":" pieUSD ","version":" 1 "}
                status,_,_,_,sign,send=self.run_client(requirements)
                self.assertEqual(status,0)
                sign.assert_called_once()
                self.assertEqual(send.call_count,2)
                self.assertEqual(sign.call_args.kwargs["domain_data"],{
                    "name":" pieUSD ","version":" 1 ","chainId":2368,"verifyingContract":requirements["asset"]
                })
                payment=client.b64_decode_json(send.call_args.kwargs["headers"]["PAYMENT-SIGNATURE"])
                self.assertEqual(int(payment["payload"]["authorization"]["validBefore"]),NOW+(60 if seconds is None else int(seconds)))
                self.assertEqual(payment["accepted"],requirements)

    def test_quote_only_keeps_working_without_signing_metadata(self):
        requirements=copy.deepcopy(self.requirements)
        requirements.pop("extra")
        requirements.pop("maxTimeoutSeconds")
        status,_,output,account,sign,send=self.run_client(requirements,quote_only=True)
        self.assertEqual(status,0)
        self.assertIn("payment quote",output)
        account.assert_not_called()
        sign.assert_not_called()
        send.assert_called_once()


if __name__=="__main__":
    unittest.main()
