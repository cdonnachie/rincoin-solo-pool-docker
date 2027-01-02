"""Unit tests: python -m unittest discover -s tests (needs aiohttp installed)."""
import asyncio
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from rinpool import consensus as c  # noqa: E402
from rinpool.settings import Settings  # noqa: E402
from rinpool.vardiff import VarDiff  # noqa: E402
from rinpool.stats import Stats  # noqa: E402
from rinpool import stratum  # noqa: E402
from rinpool.stratum import Session, StratumError, StratumServer  # noqa: E402
from rinpool.template import Job, Templates  # noqa: E402


def naive_root(leaves):
    level = list(leaves)
    while len(level) > 1:
        if len(level) & 1:
            level.append(level[-1])
        level = [c.dsha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def b58check(payload: bytes) -> str:
    raw = payload + c.dsha256(payload)[:4]
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = c.B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def bech32_encode(hrp: str, version: int, prog: bytes) -> str:
    acc = bits = 0
    data = [version]
    for b in prog:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append((acc >> bits) & 31)
    if bits:
        data.append((acc << (5 - bits)) & 31)
    expand = [ord(ch) >> 5 for ch in hrp] + [0] + [ord(ch) & 31 for ch in hrp]
    const = 1 if version == 0 else 0x2BC830A3
    poly = c._bech32_polymod(expand + data + [0] * 6) ^ const
    return hrp + "1" + "".join(c._BECH32[d] for d in data + [(poly >> 5 * (5 - i)) & 31 for i in range(6)])


H160 = bytes.fromhex("8eab5ecf4231f2128bb244b69b3a8fbfeb246bb8")
ADDR = b58check(bytes([60]) + H160)  # an "R" address
GENESIS = bytes.fromhex("01000000" + "00" * 32 + "adcd471c60b9dc56b5dc049e567106388fdf078f936a722b42edd23085c09085"
                        "00e8e467ffff001f28850000")


class Consensus(unittest.TestCase):
    def test_rinhash(self):
        # The vectors of Rincoin Core's src/test/rinhash_tests.cpp
        self.assertEqual(c.pow_hash(GENESIS)[::-1].hex(), "000096bdd6e4613ca89b074ebd6f609aba6fe3f868b34ee79380aa3bc7a8c9db")
        block1 = bytes.fromhex("00000020dbc9a8c73baa8093e74eb368f8e36fba9a606fbd4e079ba83c61e4d6bd960000902e3faad09b8f35"
                               "0a530702e126b19107be3218521dbf9eb5b394ca40e11278d9ebe767ffff001fa1070100")
        self.assertEqual(c.pow_hash(block1)[::-1].hex(), "00002adfb206d5d942abc963b93fa2edb479eb7b6f589f5318ddda5cd732ec19")
        fixed = c.header80(0x20000000, bytes(32), bytes.fromhex("0102030405060708090a0b0c0d0e0f10111213141516171819202122232425fe")[::-1],
                           1750000000, "1e0fffff", (0xDEADBEEF).to_bytes(4, "little"))
        self.assertEqual(c.pow_hash(fixed)[::-1].hex(), "02b229adf0a67d35cfd176d5ee46b750ca698b97e1edc479787090856ca33222")

    def test_addresses(self):
        self.assertTrue(ADDR.startswith("R"))
        self.assertEqual(c.address_script(ADDR, "main"), b"\x76\xa9\x14" + H160 + b"\x88\xac")
        p2sh = b58check(bytes([122]) + H160)
        self.assertTrue(p2sh.startswith("r"))
        self.assertEqual(c.address_script(p2sh, "main"), b"\xa9\x14" + H160 + b"\x87")
        self.assertEqual(c.address_script(b58check(bytes([50]) + H160), "main"), b"\xa9\x14" + H160 + b"\x87")
        test = b58check(bytes([65]) + H160)
        self.assertTrue(test.startswith("T"))
        self.assertEqual(c.address_script(test, "test")[3:23], H160)
        wpkh = bech32_encode("rin", 0, H160)
        self.assertEqual(c.address_script(wpkh, "main"), b"\x00\x14" + H160)
        self.assertEqual(c.address_script(wpkh.upper(), "main"), b"\x00\x14" + H160)
        wsh = bech32_encode("rin", 0, bytes(range(32)))
        self.assertEqual(c.address_script(wsh, "main"), b"\x00\x20" + bytes(range(32)))
        for bad, net in [(test, "main"), (ADDR[:-1] + ("2" if ADDR[-1] != "2" else "3"), "main"), (ADDR, "test"),
                         (wpkh, "test"), (bech32_encode("rin", 1, bytes(32)), "main"), (wpkh[:-1] + "q", "main"),
                         (b58check(bytes([0]) + H160), "main"), ("", "main"), ("0OIl", "main")]:
            with self.assertRaises(ValueError, msg=bad):
                c.address_script(bad, net)

    def test_witness_commitment(self):
        # A block with only a coinbase: the commitment every such block carries
        self.assertEqual(c.witness_commitment([]).hex(),
                         "6a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf9")
        self.assertEqual(c.witness_commitment([c.dsha256(b"a")])[6:],
                         c.dsha256(c.dsha256(bytes(32) + c.dsha256(b"a")) + bytes(32)))

    def test_with_witness(self):
        cb1, cb2 = c.coinbase_parts(900000, b"/t/", 400000000, b"\x51", [(0, c.witness_commitment([]))])
        stripped = cb1 + bytes(8) + cb2
        full = c.with_witness(stripped)
        self.assertEqual(full[:6], stripped[:4] + b"\x00\x01")
        self.assertEqual(full[-38:], b"\x01\x20" + bytes(32) + bytes(4))
        self.assertEqual(full[6:-38], stripped[4:-4])

    def test_script_height(self):
        self.assertEqual(c.script_height(1), b"\x51")
        self.assertEqual(c.script_height(16), b"\x60")
        self.assertEqual(c.script_height(17), b"\x01\x11")
        self.assertEqual(c.script_height(111), b"\x01\x6f")  # as the node built it on regtest
        self.assertEqual(c.script_height(128), b"\x02\x80\x00")
        self.assertEqual(c.script_height(470312), bytes([3]) + (470312).to_bytes(3, "little"))

    def test_merkle(self):
        for n in range(0, 12):
            txids = [c.dsha256(bytes([i])) for i in range(n)]
            cb = c.dsha256(b"coinbase")
            self.assertEqual(c.merkle_root(cb, c.merkle_branch(txids)), naive_root([cb] + txids), n)

    def test_coinbase_limit(self):
        c.coinbase_parts(470312, b"/rincoin-solo/" + b"x" * 32 + b"/", 1, b"\x51")
        with self.assertRaises(ValueError):
            c.coinbase_parts(470312, b"x" * 90, 1, b"\x51")


class FakeWriter:
    def __init__(self):
        self.lines = []

    def write(self, b):
        self.lines.append(b)

    async def drain(self):
        pass

    def get_extra_info(self, _):
        return ("127.0.0.1", 1)

    def close(self):
        pass


class FakeRpc:
    def __init__(self):
        self.submitted = []

    async def call(self, method, *params, timeout=30):
        if method == "submitblock":
            self.submitted.append(params[0])
            return None
        if method == "getblocktemplate":
            self.template_request = params[0]
            return self.template
        raise AssertionError(method)


class Shares(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.settings = Settings(os.path.join(self.dir, "s.json"), 1.0)
        self.stats = Stats(os.path.join(self.dir, "p.json"))
        self.rpc = FakeRpc()
        self.templates = Templates(self.rpc, self.settings)
        self.pool = StratumServer(self.templates, self.stats, self.settings, "main", 1e-12)
        self.addr = ADDR

    def job(self, jid, ntime, target=1, commitment=None):
        j = Job(id=jid, height=470312, prev_hash="00" * 32, version=0x20000000, bits="1d00ffff", target=target,
                ntime=ntime, value=400000000, tag=b"/t/", txs=[], branch=[], commitment=commitment, clean=True)
        self.templates.jobs[jid] = j
        self.templates.current = j
        return j

    def session(self):
        s = Session(self.pool, None, FakeWriter(), bytes.fromhex("00000001"))
        asyncio.run(s.authorize(self.addr + ".rig", "d=1e-12"))
        return s

    def find_nonce(self, s, job, ntime, min_diff):
        for n in range(1 << 20):
            nonce_le = n.to_bytes(4, "little")
            *_, diff = s._check(job, bytes(4), ntime, nonce_le, job.version)
            if diff >= min_diff:
                return nonce_le[::-1].hex(), diff
        raise AssertionError("no nonce")

    def test_fixed_difficulty(self):
        # Held: quick shares, a long silence and a low network difficulty all leave it alone
        v = VarDiff(256, minimum=0.001, fixed=True)
        for t in range(100):
            self.assertIsNone(v.record(1000 + t * 0.1))
        self.assertIsNone(v.idle_check(10 ** 6))
        self.assertIsNone(v.cap(100))
        self.assertEqual(v.difficulty, 256)
        self.assertIsNotNone(VarDiff(256, minimum=0.001).cap(100))

    def test_fixed_setting(self):
        path = os.path.join(self.dir, "old.json")
        with open(path, "w") as f:
            json.dump({"name": "rig", "startDifficulty": 512.0}, f)  # saved before the option existed
        loaded = Settings(path, 256.0)
        self.assertEqual((loaded.start_difficulty(), loaded.fixed_difficulty()), (512.0, False))
        self.assertIsNotNone(loaded.save({"name": "", "startDifficulty": 512, "fixedDifficulty": "yes"}))
        self.assertIsNone(loaded.save({"name": "", "startDifficulty": 512, "fixedDifficulty": True}))
        self.assertTrue(Settings(path, 256.0).fixed_difficulty())

    def test_fixed_applies_to_connected_miners(self):
        s = Session(self.pool, None, FakeWriter(), bytes.fromhex("00000001"))
        asyncio.run(s.authorize(self.addr + ".rig", "x"))
        s.vardiff.difficulty = 3.0  # where vardiff had taken it
        self.pool.sessions.add(s)
        self.settings.save({"name": "", "startDifficulty": 64, "fixedDifficulty": True})
        asyncio.run(self.pool.apply_settings())
        self.assertEqual((s.vardiff.difficulty, s.vardiff.fixed, s.worker.difficulty), (64, True, 64))
        # a miner that asked for its own with d= is held at that
        t = self.session()
        self.pool.sessions.add(t)
        asyncio.run(self.pool.apply_settings())
        self.assertEqual(t.vardiff.difficulty, 1e-12)
        self.settings.save({"name": "", "startDifficulty": 64, "fixedDifficulty": False})
        asyncio.run(self.pool.apply_settings())
        self.assertFalse(s.vardiff.fixed)

    def test_reconnect_starts_hashrate_afresh(self):
        s = Session(self.pool, None, FakeWriter(), bytes.fromhex("00000001"))
        asyncio.run(s.authorize(self.addr + ".rig", "x"))
        w = s.worker
        now = time.time()
        w.window.extend((now - 300 + i, 0.01) for i in range(100))  # the previous run's shares
        w.connections = 0  # every connection closed
        asyncio.run(Session(self.pool, None, FakeWriter(), bytes.fromhex("00000002")).authorize(self.addr + ".rig", "x"))
        self.assertEqual(len(w.window), 0)
        w.window.append((now + 40, 0.01))
        self.assertAlmostEqual(w.hashrate(now + 40), 0.01 * 2**32 / 40, delta=0.01 * 2**32)

    def test_bad_address(self):
        s = Session(self.pool, None, FakeWriter(), b"\0\0\0\1")
        with self.assertRaises(StratumError) as e:
            asyncio.run(s.authorize("not-an-address.rig", "x"))
        self.assertEqual(e.exception.code, 24)

    def test_unknown_job_and_duplicate(self):
        s = self.session()
        with self.assertRaises(StratumError) as e:
            asyncio.run(s.submit("w", "ff", "00000000", "5f5e1000", "00000000"))
        self.assertEqual(e.exception.code, 21)
        j = self.job("1", 0x5F5E1000)
        nonce, _ = self.find_nonce(s, j, j.ntime, 1e-12)
        self.assertTrue(asyncio.run(s.submit("w", "1", "00000000", "5f5e1000", nonce)))
        self.assertTrue(asyncio.run(s.submit("w", "1", "00000000", "5f5e1000", nonce)))
        self.assertEqual(s.worker.accepted, 1)

    def test_low_difficulty(self):
        s = self.session()
        j = self.job("1", 0x5F5E1000)
        s.vardiff.difficulty = 1e6
        with self.assertRaises(StratumError) as e:
            asyncio.run(s.submit("w", "1", "00000000", "5f5e1000", "00000000"))
        self.assertEqual(e.exception.code, 23)
        self.assertEqual(s.worker.rejected, 1)

    def test_block_submitted_with_own_payout(self):
        s = self.session()
        j = self.job("1", 0x5F5E1000, target=(1 << 256) - 1)
        nonce, _ = self.find_nonce(s, j, j.ntime, 1e-12)
        self.assertTrue(asyncio.run(s.submit("w", "1", "00000000", "5f5e1000", nonce)))
        self.assertEqual(len(self.rpc.submitted), 1)
        self.assertIn(c.address_script(self.addr, "main").hex(), self.rpc.submitted[0])
        self.assertEqual(self.stats.blocks[0]["status"], "pending")

    def test_raised_difficulty_resends_job_and_keeps_old_shares_briefly(self):
        """cpuminer-opt takes up a new difficulty with the next job: the pool sends the job again,
        and shares at the old difficulty found in the meantime still count for a while."""
        j = self.job("1", 0x5F5E1000)
        s = self.session()
        s.vardiff.difficulty = 1e-12
        asyncio.run(s.set_difficulty(1e-12, resend=False))
        s.writer.lines.clear()
        s.vardiff.difficulty = 1e6
        asyncio.run(s.set_difficulty(1e6))
        sent = [json.loads(line) for line in s.writer.lines]
        self.assertEqual([m["method"] for m in sent], ["mining.set_difficulty", "mining.notify"])
        self.assertEqual(sent[1]["params"][0], "1")
        nonce, _ = self.find_nonce(s, j, j.ntime, 1e-12)
        self.assertTrue(asyncio.run(s.submit("w", "1", "00000000", "5f5e1000", nonce)))
        self.assertEqual((s.worker.accepted, s.worker.rejected), (1, 0))
        # After the grace period the old difficulty no longer counts
        s.diff_changed_at -= stratum.DIFF_GRACE + 1
        nonce2 = next(n for n in (format(i, "08x") for i in range(1, 1 << 20)) if n != nonce)
        with self.assertRaises(StratumError):
            asyncio.run(s.submit("w", "1", "00000000", "5f5e1000", nonce2))

    def test_block_carries_the_coinbase_witness(self):
        s = self.session()
        commitment = c.witness_commitment([])
        j = self.job("1", 0x5F5E1000, target=(1 << 256) - 1, commitment=commitment)
        nonce, _ = self.find_nonce(s, j, j.ntime, 1e-12)
        self.assertTrue(asyncio.run(s.submit("w", "1", "00000000", "5f5e1000", nonce)))
        block = bytes.fromhex(self.rpc.submitted[0])
        cb1, cb2 = j.coinbase(s.script)
        stripped = cb1 + s.extranonce1 + bytes(4) + cb2
        self.assertEqual(block[80:81], b"\x01")
        self.assertEqual(block[81:], c.with_witness(stripped))
        self.assertIn(commitment, stripped)
        # The header commits to the txid, which leaves the witness out
        self.assertEqual(block[36:68], c.merkle_root(c.dsha256(stripped), []))

    def test_template_rules_and_trim(self):
        txs = [{"data": "00", "txid": "%064x" % (i + 1), "hash": "%064x" % (i + 101), "fee": 10} for i in range(4)]
        self.rpc.template = {"transactions": txs, "coinbasevalue": 400000040, "previousblockhash": "11" * 32,
                             "height": 900000, "version": 0x20000000, "bits": "1d00ffff", "target": "00" * 4 + "ff" * 28,
                             "mintime": 0, "default_witness_commitment": c.witness_commitment(
                                 [bytes.fromhex(t["hash"])[::-1] for t in txs]).hex()}
        self.templates.max_txs = 0
        job = asyncio.run(self.templates._make_job())
        self.assertEqual(self.rpc.template_request, {"rules": ["mweb", "segwit"]})
        self.assertEqual(job.commitment.hex(), self.rpc.template["default_witness_commitment"])
        self.templates.max_txs = 2
        job = asyncio.run(self.templates._make_job())
        self.assertEqual((len(job.txs), job.value), (2, 400000020))
        self.assertEqual(job.commitment, c.witness_commitment([bytes.fromhex(t["hash"])[::-1] for t in txs[:2]]))
        self.rpc.template["mweb"] = "00"
        with self.assertRaises(RuntimeError):
            asyncio.run(self.templates._make_job())


class BlockPages(unittest.TestCase):
    def stats(self):
        return Stats(os.path.join(tempfile.mkdtemp(), "pool.json"))

    def test_pages_newest_first(self):
        stats = self.stats()
        w = stats.worker("addr.rig", "addr")
        for h in range(1, 138):
            stats.block(w, h, "%064x" % h, 100, "pending", None)
        p1 = stats.blocks_page(1, 50)
        self.assertEqual((p1["page"], p1["pages"], p1["total"], len(p1["blocks"])), (1, 3, 137, 50))
        self.assertEqual(p1["blocks"][0]["height"], 137)
        p3 = stats.blocks_page(3, 50)
        self.assertEqual([b["height"] for b in p3["blocks"]], list(range(37, 0, -1)))
        # Out of range pages are clamped
        self.assertEqual(stats.blocks_page(99, 50)["page"], 3)
        self.assertEqual(stats.blocks_page(0, 50)["page"], 1)
        empty = self.stats().blocks_page(1, 50)
        self.assertEqual((empty["page"], empty["pages"], empty["blocks"]), (1, 1, []))

    def test_best_share_keeps_its_jobs_network_difficulty(self):
        stats = self.stats()
        w = stats.worker("addr.rig", "addr")
        stats.share(w, 0.004, 0.299, True, 877850, 0.31)
        stats.share(w, 0.004, 0.1, True, 877859, 0.2867)
        self.assertEqual((stats.best_since_block["difficulty"], stats.best_since_block["networkDifficulty"]), (0.299, 0.31))

    def test_filter_on_and_off_the_chain(self):
        stats = self.stats()
        w = stats.worker("addr.rig", "addr")
        statuses = ["pending", "stale", "mature", "orphaned", "stale", "rejected", "mature"] * 20
        for h, status in enumerate(statuses):
            stats.block(w, h, "%064x" % h, 100, status, None)
        chain = stats.blocks_page(1, 50, "chain")
        self.assertEqual(chain["counts"], {"all": 140, "chain": 60, "off": 80})
        self.assertEqual((chain["total"], chain["pages"]), (60, 2))
        self.assertTrue(all(b["status"] in ("pending", "mature") for b in chain["blocks"]))
        off = stats.blocks_page(2, 50, "off")
        self.assertEqual((off["total"], len(off["blocks"])), (80, 30))
        self.assertTrue(all(b["status"] in ("stale", "orphaned", "rejected") for b in off["blocks"]))
        self.assertEqual(stats.blocks_page(1, 50, "bogus")["show"], "all")

    def test_earned(self):
        stats = self.stats()
        w = stats.worker("addr.rig", "addr")
        for h, status in enumerate(["pending", "mature", "stale", "rejected", "mature"]):
            stats.block(w, h, "%064x" % h, 100, status, None)
        self.assertEqual(stats.summary(0)["earned"], {"pending": 100, "mature": 200})

    def test_blocks_by_worker(self):
        stats = self.stats()
        a, b = stats.worker("addr.a", "addr"), stats.worker("addr.b", "addr")
        a.connections = b.connections = 1
        for h, (w, status) in enumerate([(a, "mature"), (a, "pending"), (b, "mature"), (b, "stale"), (a, "orphaned")]):
            stats.block(w, h, "%064x" % h, 100, status, None)
        stats.blocks[-1]["time"] -= 2 * 86400  # the first block found, two days ago
        now = stats.blocks[0]["time"]
        rows = stats.blocks_by_worker(now)
        self.assertEqual([r["worker"] for r in rows], ["addr.a", "addr.b"])
        self.assertEqual(rows[0]["counts"], {"1h": 1, "6h": 1, "12h": 1, "24h": 1, "7d": 2, "all": 2})
        self.assertEqual((rows[0]["earned"], rows[1]["counts"]["all"]), (200, 1))
        self.assertEqual({w["name"]: w["blocks"] for w in stats.summary(now)["workers"]}, {"addr.a": 2, "addr.b": 1})


class HistoryTests(unittest.TestCase):
    def test_series_and_reload(self):
        from rinpool.history import History
        path = os.path.join(tempfile.mkdtemp(), "h.json")
        h = History(path)
        for i in range(7):  # seven workers: five named, two folded into Other
            h.record(f"addr.w{i}", 100.0 * (i + 1), 500.0, True, 9e6)
        h.record("addr.w0", 100.0, 3.0, False, 9e6)
        h.save()
        s = History(path).series("24h")
        self.assertEqual(s["bucket"], 900)
        self.assertEqual(len(s["buckets"]), 96)
        self.assertEqual(s["workers"], ["addr.w6", "addr.w5", "addr.w4", "addr.w3", "addr.w2"])
        last = s["buckets"][-1]
        self.assertEqual((last["accepted"], last["rejected"]), (7, 1))
        self.assertEqual(last["best"], 500.0)
        self.assertEqual(last["net"], 9e6)
        self.assertGreater(last["other"], 0)

    def test_averages_count_only_running_time(self):
        import time
        from rinpool.history import History, STEP
        h = History(os.path.join(tempfile.mkdtemp(), "h.json"))
        now = time.time()
        h.runs = [[now - 2 * 3600, now]]  # up for the last 2 hours only
        h.record("addr.rig", 1000.0, 1000.0, True, None)
        old = int(now - 1.5 * 3600) // STEP * STEP
        h.steps[old] = {"net": None, "w": {"addr.rig": [5000.0, 1, 0, 1.0]}}
        a = h.averages()
        start = int(now - 3600) // STEP * STEP
        self.assertAlmostEqual(a[3600], 1000.0 * 2**32 / (now - start), delta=a[3600] * 0.01)
        # 6 h and 24 h divide by the 2 hours the pool ran, not the whole span
        self.assertAlmostEqual(a[6 * 3600], 6000.0 * 2**32 / 7200, delta=a[6 * 3600] * 0.01)
        self.assertEqual(a[6 * 3600], a[86400])
        self.assertIsNone(History(os.path.join(tempfile.mkdtemp(), "e.json")).averages()[3600])


if __name__ == "__main__":
    unittest.main()
