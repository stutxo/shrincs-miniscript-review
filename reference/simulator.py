"""Test-only issuance simulator. Local SQLite is not rollback-resistant storage."""

from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
import sqlite3

from .planner import f_size, uint

# The test backend only creates UXMSS(3) keys. Smaller quotas use a prefix.
F_LENGTHS = (548, 564, 580, 580)


class StaleQuote(ValueError):
    """A new plan is needed. No automatic mode substitution is allowed."""


@dataclass(frozen=True)
class Quote:
    public: bytes
    mode: str
    digest: bytes
    hash_type: int
    length: int
    remaining: int
    token: bytes | None  # None means a verified, cached response

    @property
    def identity(self):
        return (self.public, self.mode, self.digest, self.hash_type)

    def offer(self, label):
        item = dict(key=label, mode=self.mode, length=self.length)
        if self.token is None:
            return dict(item, cached_for=self.digest.hex())
        return dict(item, remaining=self.remaining)


class Simulator:
    """A ledger for public test keys. Backend takes a counter for F and None for L."""

    def __init__(self, path, backend):
        # Opening a missing ledger must never initialize fresh counters.
        self.uri = Path(path).resolve().as_uri() + "?mode=rw"
        self.backend = backend

    @contextmanager
    def _db(self, write=False):
        with closing(sqlite3.connect(self.uri, uri=True, isolation_level=None)) as db:
            db.execute("PRAGMA synchronous=FULL")
            with db:
                db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                yield db

    @classmethod
    def create(cls, path, backend, quotas):
        """Create a new disposable simulation with {public_bytes: (F limit, L limit)}."""
        Path(path).touch(exist_ok=False)
        sim = cls(path, backend)
        with sim._db(write=True) as db:
            db.execute("""CREATE TABLE pool(
                public BLOB, mode TEXT, quota INTEGER, used INTEGER DEFAULT 0,
                enabled INTEGER DEFAULT 1, token BLOB,
                PRIMARY KEY(public, mode))""")
            db.execute("""CREATE TABLE receipt(
                public BLOB, mode TEXT, digest BLOB, hash_type INTEGER,
                slot INTEGER, response BLOB,
                PRIMARY KEY(public, mode, digest, hash_type), UNIQUE(public, mode, slot))""")
            for public, (f_limit, l_limit) in quotas.items():
                if not isinstance(public, bytes) or len(public) != 48:
                    raise ValueError("expected a test public key")
                for mode, limit in (
                    ("F", uint(f_limit, len(F_LENGTHS))),
                    ("L", uint(l_limit, 1 << 40)),
                ):
                    db.execute(
                        "INSERT INTO pool(public,mode,quota,token) VALUES(?,?,?,randomblob(16))",
                        (public, mode, limit),
                    )
        return sim

    def counts(self):
        """Audit-only count of reservations, including interrupted attempts."""
        with self._db() as db:
            return {(p, m): n for p, m, n in db.execute("SELECT public,mode,used FROM pool")}

    def lose_f_state(self, public):
        """Model a restore where the signer cannot establish its current F counter."""
        with self._db(write=True) as db:
            db.execute(
                "UPDATE pool SET enabled=0,token=randomblob(16) WHERE public=? AND mode='F'",
                (public,),
            )

    @staticmethod
    def _lookup(db, public, mode, digest, hash_type):
        identity = public, mode, digest, hash_type
        row = db.execute(
            """SELECT response FROM receipt
                          WHERE public=? AND mode=? AND digest=? AND hash_type=?""",
            identity,
        ).fetchone()
        if row is not None:
            if row[0] is None:  # An uncertain or still running request stays unavailable.
                return None, None, None
            return Quote(*identity, len(row[0]), 0, None), row[0], None
        pool = db.execute(
            """SELECT quota,used,token FROM pool
                            WHERE public=? AND mode=? AND enabled=1""",
            (public, mode),
        ).fetchone()
        if not pool or pool[1] >= pool[0]:
            return None, None, None
        limit, slot, token = pool
        length = F_LENGTHS[slot] if mode == "F" else 5777
        return Quote(*identity, length + hash_type, limit - slot, token), None, slot

    def _verify(self, quote, response):
        if not response or len(response) != quote.length:
            raise ValueError("response length changed")
        if quote.hash_type and response[-1] != quote.hash_type:
            raise ValueError("unexpected hash type")
        raw = response[:-1] if quote.hash_type else response
        if not raw:
            raise ValueError("missing signature")
        mode = "L" if raw[0] == 255 else "F"
        size = 5777 if mode == "L" else f_size(255 - raw[0])
        if mode != quote.mode or len(raw) != size:
            raise ValueError("unexpected response encoding")
        if not self.backend.verify(quote.public, quote.digest, raw):
            raise ValueError("signature verification failed")
        return response

    def quote(self, public, mode, digest, hash_type):
        if mode not in ("F", "L") or not isinstance(digest, bytes) or len(digest) != 32:
            raise ValueError("invalid signing request")
        uint(hash_type, 1)
        with self._db() as db:
            q, cached, _ = self._lookup(db, public, mode, digest, hash_type)
        if cached is not None:
            self._verify(q, cached)
        return q

    def issue(self, q):
        """Redeem one selected quote. No transaction spans independent signers."""
        with self._db(write=True) as db:
            current, cached, slot = self._lookup(db, *q.identity)
            if cached is None:
                if current != q:
                    raise StaleQuote("changed, unavailable or already reserved")
                db.execute(
                    """UPDATE pool SET used=used+1,token=randomblob(16)
                            WHERE public=? AND mode=?""",
                    (q.public, q.mode),
                )
                db.execute("INSERT INTO receipt VALUES(?,?,?,?,?,NULL)", (*q.identity, slot))
        # The reservation is committed and the database lock released before signing.
        if cached is not None:
            return self._verify(q, cached)
        raw = self.backend.sign(q.public, q.digest, slot if q.mode == "F" else None)
        response = self._verify(q, raw + (bytes([q.hash_type]) if q.hash_type else b""))
        with self._db(write=True) as db:
            updated = db.execute(
                """UPDATE receipt SET response=?
                WHERE public=? AND mode=? AND digest=? AND hash_type=? AND slot=? AND response IS NULL""",
                (response, *q.identity, slot),
            )
            if updated.rowcount != 1:
                raise StaleQuote("reservation no longer present")
        return response
