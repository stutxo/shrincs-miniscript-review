"""Local, single-node regtest for the design examples. Public test material only."""

from os import urandom

from feature_p2mr import P2MRTest, Tree
from test_framework.wallet import MiniWallet
from transactions import Fixture, Case, CHECK, ADD, F_ONLY, L_ONLY, L_LATER, op
from mode_select import threshold_keys


class ReviewTest(P2MRTest):
    def set_test_params(self):
        super().set_test_params()

    def fixture(self, key):
        return Fixture(self.label + key, depth=1)

    def funding(self, script, count=3):
        return self.fund(Tree([("policy", op.CScript(script))]), count)

    def prepare(self, script, coins, seq=0xFFFFFFFD):
        case = Case([script])
        tx, spent = self.spend(next(coins))
        assert case.coin.scriptPubKey == spent[0].scriptPubKey
        tx.version = 2
        tx.vin[0].nSequence = seq
        case.tx = tx
        case.coin = spent[0]
        return case

    def thresholds(self, layout):
        owners = []
        for i in range(3):
            primary = self.fixture(f"{layout}-p{i}")
            recovery = primary if layout == "composite" else self.fixture(f"{layout}-r{i}")
            owners.append((primary, recovery))
        if layout == "composite":
            a, b, c = (primary for primary, _ in owners)
            script = [a.key, CHECK, b.key, ADD, c.key, ADD, 2, op.OP_NUMEQUAL]
            sizes = (1259, 6488, 11717)
        elif layout == "guarded":
            script = []
            for i, (a, b) in enumerate(owners):
                pair = F_ONLY + [a.key, CHECK, op.OP_IFDUP, op.OP_NOTIF]
                pair += L_ONLY + [b.key, CHECK, op.OP_ENDIF]
                if i:
                    pair = [op.OP_TOALTSTACK] + pair + [op.OP_FROMALTSTACK, op.OP_ADD]
                script += pair
            script += [2, op.OP_EQUAL]
            sizes = (1469, 6699, 11929)
        else:
            script = threshold_keys(owners)
            sizes = (1436, 6665, 11894)
        coins = self.funding(script)
        group = []
        for plan, n in zip(("FF-", "FL-", "LL-"), sizes):
            case = self.prepare(script, coins)
            args = []
            for i in (2, 1, 0):
                mode = plan[i]
                if mode == "-":
                    args.append(b"")
                else:
                    key = owners[i][int(mode == "L")]
                    args.append(key.sign(case, mode))
                if layout == "guarded" and mode != "F":
                    args.append(b"")
            case.trial(plan, args, True, n)
            tx = case.tx
            assert len(tx.serialize_without_witness()) == 94
            assert tx.get_vsize() == (n + 378 + 3) // 4
            relay = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
            assert not relay["allowed"] and relay["reject-reason"] == "bad-witness-nonstandard", (
                relay
            )
            print(layout, plan, n, tx.get_vsize(), relay["reject-reason"], flush=True)
            group.append(tx)
        self.block_submit(group, None, f"{layout} three mode combinations")

    def budgets(self):
        key = self.fixture("order")
        script = [key.key, CHECK]
        coins = self.funding(script)
        # Use one of the two depth-one stateful slots, then choose L for
        # the larger allowance while retaining the last F for the smaller one.
        for mode, cap, after in (("F", 605, 1), ("L", 5834, 1), ("F", 605, 2)):
            case = self.prepare(script, coins)
            case.trial(mode, [key.sign(case, mode)], True, cap)
            assert key.counter == after
            self.block_submit([case.tx], None, f"{mode} witness {cap}, F counter {after}")

    def delay(self):
        key = self.fixture("delay")
        script = L_LATER + [key.key, CHECK]
        coins = self.funding(script)
        h = self.nodes[0].getblockcount()
        early = self.prepare(script, coins)
        early.trial("immediate", [key.sign(early, "F")], True, 617)
        self.block_submit([early.tx], None, "F with relative lock disabled at age 1")
        delayed = []
        for mode, n in (("F", 617), ("L", 5846)):
            case = self.prepare(script, coins, seq=144)
            case.trial(mode, [key.sign(case, mode)], True, n)
            delayed.append(case.tx)
        self.generate(self.nodes[0], 141)
        assert self.nodes[0].getblockcount() == h + 142
        for mode, tx in zip("FL", delayed):
            self.block_submit([tx], "bad-txns-nonfinal", f"{mode}, seq 144 at age 143")
        self.generate(self.nodes[0], 1)
        self.block_submit(delayed, None, "same F and L transactions at age 144")
        assert self.nodes[0].getblockcount() == h + 144

    def run_test(self):
        self.label = "public regtest fixture/" + urandom(16).hex()
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 101)
        for layout in ("composite", "guarded", "selected"):
            self.thresholds(layout)
        self.budgets()
        self.delay()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O.")
    ReviewTest(__file__).main()
