"""The Tiffin eth app's Ledger-compatible protocol, checked by independent code: Ledger's own
client (@ledgerhq/hw-app-eth with the WebHID framing, `ledgerjs.js`) against the simulator
(tiffin-apps `libs/tiffin-ledger-eth`, `eth_sim`), and eth-account for addresses, transactions
and messages.

    (cd tiffin-apps && cargo build -p tiffin-ledger-eth --example eth_sim)
    npm install --ignore-scripts --prefix DIR @ledgerhq/hw-app-eth @ledgerhq/hw-transport \\
        @ledgerhq/hw-transport-webhid
    TIFFIN_ETH_SIM=../tiffin-apps/target/debug/examples/eth_sim NODE_PATH=DIR/node_modules \\
        uv run --no-project --with eth-account --with pytest python -m pytest -v tests/eth

On the board (the eth app installed; touches by the dev console), set TIFFIN_ETH_BOARD=frames
(any firmware) or TIFFIN_ETH_BOARD=ledger (firmware built with ledger-compat, the gate's `ledger`
verb) instead of TIFFIN_ETH_SIM. The account is the device's recovery phrase's: with
TIFFIN_ETH_PHRASE=abandon (a board set up with the test phrase "abandon ... about") it must be that
phrase's address, as in every wallet; otherwise every signature must recover to the address the
device gave.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

import pytest

SIM = os.environ.get("TIFFIN_ETH_SIM")
BOARD = os.environ.get("TIFFIN_ETH_BOARD")
pytestmark = pytest.mark.skipif(not (SIM or BOARD) or not shutil.which("node") or not os.environ.get("NODE_PATH"),
                                reason="set TIFFIN_ETH_SIM or TIFFIN_ETH_BOARD, and NODE_PATH (see the module docstring)")
eth_account = pytest.importorskip("eth_account")
import rlp  # noqa: E402
from eth_account import Account  # noqa: E402
from eth_account._utils.legacy_transactions import serializable_unsigned_transaction_from_dict  # noqa: E402
from eth_account.messages import encode_defunct, encode_typed_data  # noqa: E402
from eth_account.typed_transactions import TypedTransaction  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
MNEMONIC = "abandon " * 11 + "about"
PATH = "44'/60'/0'/0/0"
TO = "0x" + "35" * 20
# past the 16 KiB the app once buffered; 20 KiB on the board (each APDU through the bridge takes seconds)
CODE = bytes(i * 7 % 256 for i in range((20 if BOARD else 40) * 1024))
TXS = [
    # legacy, EIP-155, chain 1 (EIP-155's own example)
    {"nonce": 9, "gasPrice": 20 * 10**9, "gas": 21000, "to": TO, "value": 10**18, "data": b"", "chainId": 1},
    # legacy, a chain id over 109 (v doesn't fit a byte)
    {"nonce": 1, "gasPrice": 10**9, "gas": 50000, "to": TO, "value": 5, "data": b"\x12" * 40, "chainId": 11155111},
    # EIP-1559, large calldata (several chunks)
    {"type": 2, "nonce": 3, "maxPriorityFeePerGas": 10**9, "maxFeePerGas": 3 * 10**10, "gas": 90000, "to": TO,
     "value": 7, "data": bytes(range(256)) * 3, "chainId": 11155111, "accessList": []},
    # EIP-2930
    {"type": 1, "nonce": 4, "gasPrice": 10**9, "gas": 30000, "to": TO, "value": 1, "data": b"",
     "chainId": 137, "accessList": [{"address": TO, "storageKeys": ["0x" + "00" * 31 + "01"]}]},
    # contract creation (EIP-1559): hashed as it arrives, never buffered
    {"type": 2, "nonce": 5, "maxPriorityFeePerGas": 10**9, "maxFeePerGas": 3 * 10**10, "gas": 10**7, "to": b"",
     "value": 0, "data": CODE, "chainId": 11155111, "accessList": []},
    # legacy creation: its chain id comes after the code
    {"nonce": 6, "gasPrice": 10**9, "gas": 10**7, "to": b"", "value": 0, "data": CODE, "chainId": 11155111},
]
TYPED = {
    "types": {"EIP712Domain": [{"name": "name", "type": "string"}, {"name": "chainId", "type": "uint256"}],
              "Mail": [{"name": "contents", "type": "string"}]},
    "primaryType": "Mail",
    "domain": {"name": "Tiffin", "chainId": 1},
    "message": {"contents": "hello from the Dabao"},
}


def unsigned(tx):
    t = serializable_unsigned_transaction_from_dict(tx)
    if isinstance(t, TypedTransaction):
        from eth_account._utils.transaction_utils import transaction_rpc_to_rlp_structure
        inner = t.transaction
        ser = inner.__class__._unsigned_transaction_serializer
        fields = transaction_rpc_to_rlp_structure({k: v for k, v in inner.dictionary.items() if k not in "vrs"})
        return bytes([inner.transaction_type]) + rlp.encode(ser.from_dict(fields))
    return rlp.encode(t)


def signed(tx, sig):
    v, r, s = int(sig["v"], 16), int(sig["r"], 16), int(sig["s"], 16)
    if "type" in tx:
        return TypedTransaction.from_dict({**tx, "v": v, "r": r, "s": s}).encode()
    return rlp.encode(rlp.decode(unsigned(tx))[:6] + [v, r, s])


def run(presence="yes"):
    with tempfile.TemporaryDirectory() as d:
        pres = os.path.join(d, "presence")
        with open(pres, "w") as fh:
            fh.write(presence)
        typed = encode_typed_data(full_message=TYPED)
        job = {"path": PATH, "message": "hello from the Dabao", "domain_hash": typed.header.hex(),
               "message_hash": typed.body.hex(), "txs": [unsigned(t).hex() for t in TXS],
               "sim_args": ["5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
                            "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4", pres]}
        if BOARD:
            job["apdu_command"] = [sys.executable, os.path.join(HERE, "apdu_bridge.py"), BOARD,
                                   os.path.join(HERE, "..", "..", "tools", "board"), presence]
        jf = os.path.join(d, "job.json")
        with open(jf, "w") as fh:
            json.dump(job, fh)
        p = subprocess.run(["node", os.path.join(HERE, "ledgerjs.js"), SIM or "-", jf], capture_output=True,
                           text=True, timeout=2400 if BOARD else 120)
        assert p.returncode == 0, p.stderr
        return json.loads(p.stdout)


@pytest.fixture(scope="module")
def results():
    r = run()
    global _device_address
    _device_address = r["address"]["address"]
    return r


_device_address = None


def expected_address():
    if BOARD and os.environ.get("TIFFIN_ETH_PHRASE") != "abandon":
        # the device's own phrase: every signature must recover to the address it gave
        return _device_address
    Account.enable_unaudited_hdwallet_features()
    return Account.from_mnemonic(MNEMONIC, account_path="m/" + PATH).address


def test_config(results):
    assert results["config"]["arbitraryDataEnabled"] == 1 and results["config"]["version"] == "1.9.18"


def test_address_matches_the_mnemonic(results):
    assert results["address"]["address"] == expected_address()
    assert len(results["address"]["publicKey"]) == 130 and len(results["address"]["chainCode"]) == 64
    assert results["address_confirmed"]["address"] == expected_address()


def test_personal_message(results):
    sig = results["personal"]
    vrs = (sig["v"], int(sig["r"], 16), int(sig["s"], 16))
    assert Account.recover_message(encode_defunct(text="hello from the Dabao"), vrs=vrs) == expected_address()


def test_eip712_hashed(results):
    sig = results["eip712"]
    vrs = (sig["v"], int(sig["r"], 16), int(sig["s"], 16))
    assert Account.recover_message(encode_typed_data(full_message=TYPED), vrs=vrs) == expected_address()


@pytest.mark.parametrize("i", range(len(TXS)))
def test_transactions(results, i):
    sig = results["txs"][i]
    assert "error" not in sig, sig
    assert Account.recover_transaction(signed(TXS[i], sig)) == expected_address()


def test_refused_on_the_device(results):
    r = run("no")
    assert r["address"]["address"] == expected_address(), "no touch needed to read an address"
    for k in ("address_confirmed", "personal", "eip712"):
        assert r[k]["statusCode"] == 0x6985, (k, r[k])
    assert all(t["statusCode"] == 0x6985 for t in r["txs"])
