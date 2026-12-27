"""Rincoin block and coinbase building: RinHash proof of work, double SHA-256 txids and merkle
tree, Bitcoin-style headers and transactions with SegWit. MWEB is not active on Rincoin, so
blocks carry no extension block."""
import hashlib

import blake3
from argon2.low_level import Type, hash_secret_raw

# Difficulty 1 target, the unit of stratum share difficulty and of the node's difficulty
DIFF1 = 0x00000000FFFF0000000000000000000000000000000000000000000000000000

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

# Base58 version bytes: P2PKH, P2SH and the older second P2SH prefix (src/chainparams.cpp)
ADDRESS_VERSIONS = {
    "main": {60: "p2pkh", 122: "p2sh", 50: "p2sh"},
    "test": {65: "p2pkh", 127: "p2sh", 50: "p2sh"},
    "regtest": {111: "p2pkh", 196: "p2sh", 58: "p2sh"},
}
BECH32_HRP = {"main": "rin", "test": "trin", "regtest": "rrin"}
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

# RinHash's fixed Argon2d parameters (src/crypto/rinhash.cpp)
RINHASH_SALT = b"RinCoinSalt"


def dsha256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def pow_hash(header80: bytes) -> bytes:
    """RinHash of the header: BLAKE3, then Argon2d (2 passes over 64 KiB, one lane), then
    SHA3-256. Little-endian as hashed. Also the block hash."""
    b = blake3.blake3(header80).digest()
    a = hash_secret_raw(b, RINHASH_SALT, time_cost=2, memory_cost=64, parallelism=1, hash_len=32,
                        type=Type.D, version=19)
    return hashlib.sha3_256(a).digest()


def bits_to_target(bits_hex: str) -> int:
    bits = int(bits_hex, 16)
    exp, mant = bits >> 24, bits & 0xFFFFFF
    return mant >> (8 * (3 - exp)) if exp <= 3 else mant << (8 * (exp - 3))


def target_to_diff(target: int) -> float:
    return DIFF1 / target if target else float("inf")


def var_int(n: int) -> bytes:
    if n < 0xFD:
        return n.to_bytes(1, "little")
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def push_data(data: bytes) -> bytes:
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    return b"\x4d" + n.to_bytes(2, "little") + data


def script_height(height: int) -> bytes:
    """The height as the coinbase script starts it (BIP34): OP_0 or OP_1..OP_16 for small
    heights, otherwise a minimal script number push, as the node's CScript() << height does."""
    if height == 0:
        return b"\x00"
    if 1 <= height <= 16:
        return bytes([0x50 + height])
    num = bytearray()
    v = height
    while v:
        num.append(v & 0xFF)
        v >>= 8
    if num[-1] & 0x80:
        num.append(0)
    return push_data(bytes(num))


def b58decode_check(s: str) -> bytes:
    n = 0
    for ch in s:
        i = B58.find(ch)
        if i < 0:
            raise ValueError("not base58")
        n = n * 58 + i
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    raw = b"\x00" * (len(s) - len(s.lstrip("1"))) + raw
    if len(raw) < 5 or dsha256(raw[:-4])[:4] != raw[-4:]:
        raise ValueError("bad checksum")
    return raw[:-4]


def _bech32_polymod(values) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def segwit_decode(address: str, hrp: str) -> tuple[int, bytes]:
    """(witness version, program) of a bech32 (v0) or bech32m (v1+) address. Raises ValueError."""
    if address.lower() != address and address.upper() != address:
        raise ValueError("mixed case")
    address = address.lower()
    pos = address.rfind("1")
    if address[:pos] != hrp or pos + 7 > len(address) or len(address) > 90:
        raise ValueError("not this network")
    try:
        data = [_BECH32.index(ch) for ch in address[pos + 1:]]
    except ValueError:
        raise ValueError("not bech32") from None
    expand = [ord(ch) >> 5 for ch in hrp] + [0] + [ord(ch) & 31 for ch in hrp]
    const = _bech32_polymod(expand + data)
    version = data[0]
    if const != (1 if version == 0 else 0x2BC830A3):
        raise ValueError("bad checksum")
    acc = bits = 0
    prog = bytearray()
    for v in data[1:-6]:
        acc = (acc << 5) | v
        bits += 5
        if bits >= 8:
            bits -= 8
            prog.append((acc >> bits) & 0xFF)
    if bits >= 5 or (acc << (8 - bits)) & 0xFF:
        raise ValueError("bad padding")
    if version > 16 or not 2 <= len(prog) <= 40 or (version == 0 and len(prog) not in (20, 32)):
        raise ValueError("bad program")
    return version, bytes(prog)


def address_script(address: str, network: str) -> bytes:
    """Output script paying a Rincoin address: P2PKH, P2SH, or a bech32 P2WPKH or P2WSH.
    Raises ValueError otherwise. Witness versions above 0 are refused, so a payout never goes to
    a script the miner's own wallet may not spend."""
    if address.lower().startswith(BECH32_HRP[network] + "1"):
        version, prog = segwit_decode(address, BECH32_HRP[network])
        if version != 0:
            raise ValueError("only version 0 segwit addresses")
        return b"\x00" + bytes([len(prog)]) + prog
    raw = b58decode_check(address)
    if len(raw) != 21:
        raise ValueError("wrong length")
    kind = ADDRESS_VERSIONS[network].get(raw[0])
    if kind == "p2pkh":
        return b"\x76\xa9\x14" + raw[1:] + b"\x88\xac"
    if kind == "p2sh":
        return b"\xa9\x14" + raw[1:] + b"\x87"
    raise ValueError(f"not a {network} address")


EXTRANONCE1_SIZE = 4
EXTRANONCE2_SIZE = 4


def coinbase_parts(height: int, tag: bytes, value: int, script: bytes, extra_outputs=()):
    """The coinbase split around the extranonces: coinbase1 + extranonce1 + extranonce2 + coinbase2."""
    sig_start = script_height(height) + push_data(tag)
    sig_len = len(sig_start) + EXTRANONCE1_SIZE + EXTRANONCE2_SIZE
    if sig_len > 100:
        raise ValueError("coinbase script longer than 100 bytes")
    coinbase1 = (
        (1).to_bytes(4, "little")  # version
        + b"\x01"  # one input
        + bytes(32) + b"\xff\xff\xff\xff"  # null prevout
        + var_int(sig_len)
        + sig_start
    )
    outputs = [(value, script), *extra_outputs]
    coinbase2 = (
        b"\xff\xff\xff\xff"  # sequence
        + var_int(len(outputs))
        + b"".join(v.to_bytes(8, "little") + var_int(len(s)) + s for v, s in outputs)
        + bytes(4)  # locktime
    )
    return coinbase1, coinbase2


WITNESS_MAGIC = b"\x6a\x24\xaa\x21\xa9\xed"  # OP_RETURN, push 36, then BIP141's header


def witness_commitment(wtxids_le: list) -> bytes:
    """The coinbase output script committing to the block's witnesses (BIP141), from the
    wtxids of the transactions after the coinbase. The coinbase's own wtxid counts as zero and
    its witness reserved value is 32 zero bytes."""
    level = [bytes(32)] + list(wtxids_le)
    while len(level) > 1:
        if len(level) & 1:
            level.append(level[-1])
        level = [dsha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return WITNESS_MAGIC + dsha256(level[0] + bytes(32))


def with_witness(coinbase: bytes) -> bytes:
    """The stripped coinbase miners hash, serialised for the block with the witness reserved
    value BIP141 requires once the block commits to witnesses."""
    return coinbase[:4] + b"\x00\x01" + coinbase[4:-4] + b"\x01\x20" + bytes(32) + coinbase[-4:]


def merkle_branch(txids_le: list) -> list:
    """Sibling hashes from the coinbase (index 0) to the root, given the other txids in order.
    The coinbase's own hash never enters the branch, so one branch serves every coinbase."""
    branch = []
    level = [None] + list(txids_le)
    while len(level) > 1:
        if len(level) & 1:
            level.append(level[-1])
        branch.append(level[1])
        level = [None] + [dsha256(level[i] + level[i + 1]) for i in range(2, len(level), 2)]
    return branch


def merkle_root(coinbase_txid_le: bytes, branch: list) -> bytes:
    h = coinbase_txid_le
    for sib in branch:
        h = dsha256(h + sib)
    return h


def header80(version: int, prev_le: bytes, merkle_le: bytes, ntime: int, bits_hex: str, nonce_le: bytes) -> bytes:
    return (
        version.to_bytes(4, "little")
        + prev_le
        + merkle_le
        + ntime.to_bytes(4, "little")
        + bytes.fromhex(bits_hex)[::-1]
        + nonce_le
    )
