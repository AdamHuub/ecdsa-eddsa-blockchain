"""ARMO M1 SSI — Dual-Scheme Blockchain (ECDSA + EdDSA) Linux-Style CLI Console.

Built for the 15-20 minute live oral defense. Provides an interactive,
zero-dependency, Linux-terminal-style menu spanning every module in the repo:
  1. Wallets & Keys (ECDSA secp256k1 + EdDSA Ed25519 + message sign/verify)
  2. Transactions & Mempool (create, inspect, verify, Merkle root)
  3. Blockchain & PoW Mining (mine, inspect, validate, tamper test, config)
  4. Security Attacks (Attacks 1A, 1B, 2, and 3)
  5. Verification Tests & RFC Vectors (RFC 6979, RFC 8032, Phase D attacks)
  6. Performance Benchmarks (auto-hooks benchmarks/run_benchmarks.py)
  7. Full End-to-End Oral Defense Walkthrough

Usage:
    python main.py                  # Interactive console (pre-loaded demo state)
    python main.py --empty          # Start console with empty wallets/mempool/chain
    python main.py -h / --help      # Show CLI flags, commands, and examples
    python main.py --demo-all       # Full end-to-end walkthrough (1 -> 6)
    python main.py --attack 2       # Run one attack directly (1a/1b/1/2/3/all)
    python main.py --tests          # Run all available test suites + summary
    python main.py --bench          # Run performance benchmarks
    python main.py --no-color       # Disable ANSI terminal colors
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from attacks.ecdsa_malleability import run_malleability_attack
from attacks.ecdsa_nonce_reuse import (
    run_biased_nonce_attack,
    run_nonce_reuse_attack,
)
from attacks.helpers import DualSchemeBlockchain, MerkleTree
from attacks.replay_attack import run_demo as run_replay_demo
from blockchain.transaction import Transaction
from crypto.ecdsa import ECDSAScheme
from crypto.eddsa import EdDSAScheme, expand_private_key

ROOT_DIR = Path(__file__).resolve().parent
BOX_WIDTH = 74


# ---------------------------------------------------------------------------
# Terminal Styling & Linux-Like UI Helpers (pure stdlib, pure ASCII)
# ---------------------------------------------------------------------------


def _enable_windows_ansi() -> bool:
    """Enable ANSI escape sequences on Windows 10/11 consoles."""
    if os.name != "nt":
        return True
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_ulong()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


class Style:
    """Lightweight ANSI color helper (automatically off for pipes / --no-color)."""

    enabled: bool = False

    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    CYAN = "\033[36m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    RED = "\033[31m"
    MAGENTA = "\033[35m"

    @classmethod
    def configure(cls, force_no_color: bool = False) -> None:
        if force_no_color or not sys.stdout.isatty():
            cls.enabled = False
            return
        cls.enabled = _enable_windows_ansi()

    @classmethod
    def wrap(cls, text: str, *codes: str) -> str:
        if not cls.enabled or not codes:
            return text
        return "".join(codes) + text + cls.RESET

    @classmethod
    def ok(cls, text: str) -> str:
        return cls.wrap(text, cls.GREEN, cls.BOLD)

    @classmethod
    def err(cls, text: str) -> str:
        return cls.wrap(text, cls.RED, cls.BOLD)

    @classmethod
    def warn(cls, text: str) -> str:
        return cls.wrap(text, cls.YELLOW)

    @classmethod
    def title(cls, text: str) -> str:
        return cls.wrap(text, cls.CYAN, cls.BOLD)

    @classmethod
    def dim(cls, text: str) -> str:
        return cls.wrap(text, cls.DIM)

    @classmethod
    def key(cls, text: str) -> str:
        return cls.wrap(text, cls.MAGENTA, cls.BOLD)


def _clear_screen() -> None:
    """Clear screen when running interactively; skip on redirected output."""
    if sys.stdout.isatty():
        os.system("cls" if os.name == "nt" else "clear")


def _box_header(title: str, subtitle: str = "") -> None:
    """Print an ASCII box header safe on Windows cp1252 and Linux terminals."""
    border = "+" + "-" * (BOX_WIDTH - 2) + "+"
    print()
    print(Style.wrap(border, Style.CYAN))
    line = f" {title}".ljust(BOX_WIDTH - 2)
    print(Style.wrap("|", Style.CYAN) + Style.title(line) + Style.wrap("|", Style.CYAN))
    if subtitle:
        sub = f" {subtitle}".ljust(BOX_WIDTH - 2)
        print(Style.wrap("|", Style.CYAN) + Style.dim(sub) + Style.wrap("|", Style.CYAN))
    print(Style.wrap(border, Style.CYAN))


def _banner(title: str) -> None:
    """Compact ASCII divider for demo sections."""
    print("\n" + Style.wrap("=" * BOX_WIDTH, Style.CYAN))
    print(Style.title(title))
    print(Style.wrap("=" * BOX_WIDTH, Style.CYAN))


def _ask(prompt_text: str) -> Optional[str]:
    """Read a line from stdin; return None cleanly on Ctrl+C / EOF."""
    try:
        return input(prompt_text).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None


def _linux_prompt(section: str = "~") -> Optional[str]:
    """Display a Linux-style shell prompt and return the entered command."""
    user_host = Style.wrap("armo@blockchain", Style.GREEN, Style.BOLD)
    path = Style.wrap(section, Style.CYAN, Style.BOLD)
    return _ask(f"\n{user_host}:{path}$ ")


def _pause() -> None:
    """Pause after output in interactive TTY sessions so menus stay readable."""
    if sys.stdin.isatty() and sys.stdout.isatty():
        _ask(Style.dim("\n[Press Enter to continue] "))


def _tag_bool(value: bool, true_label: str = "ON", false_label: str = "OFF") -> str:
    return Style.ok(true_label) if value else Style.warn(false_label)


def _status_bar(session: "SessionState") -> None:
    """Show live node status right under the main menu header."""
    chain = session.chain
    blocks = len(chain.chain)
    nonces_tag = _tag_bool(chain.enforce_nonces, "ON", "OFF")
    lows_tag = _tag_bool(chain.enforce_low_s, "ON", "OFF")
    print(
        f"  {Style.dim('crypto:')} crypto.ecdsa + crypto.eddsa   "
        f"{Style.dim('wallets:')} {len(session.wallets)}   "
        f"{Style.dim('mempool:')} {len(session.mempool)}   "
        f"{Style.dim('blocks:')} {blocks}"
    )
    print(
        f"  {Style.dim('pow_diff:')} {chain.difficulty}   "
        f"{Style.dim('enforce_nonces:')} {nonces_tag}   "
        f"{Style.dim('enforce_low_s:')} {lows_tag}"
    )
    print(Style.dim("  cmds: <number> | status | clear | help | back/.. | exit/quit"))


def _print_help() -> None:
    print("\nAvailable shell-like commands at any menu prompt:")
    print(f"  {Style.key('<number>')}     Select a menu entry")
    print(f"  {Style.key('status')}       Print live wallets, mempool, and chain status")
    print(f"  {Style.key('clear/cls')}    Clear the terminal screen")
    print(f"  {Style.key('help/?')}       Show this help text")
    print(f"  {Style.key('back/..')}      Return to the parent menu (same as 0)")
    print(f"  {Style.key('exit/quit/q')}  Exit the console")


def _print_status(session: "SessionState") -> None:
    _box_header("NODE STATUS")
    print(f"  Wallets        : {len(session.wallets)}")
    print(f"  Mempool txs    : {len(session.mempool)}")
    print(f"  Chain height   : {len(session.chain.chain)} block(s) (incl. Genesis #0)")
    print(f"  PoW difficulty : {session.chain.difficulty}")
    print(f"  enforce_nonces : {session.chain.enforce_nonces}")
    print(f"  enforce_low_s  : {session.chain.enforce_low_s}")
    if session.wallets:
        print("\n  Balances & expected nonces:")
        for w in session.wallets.values():
            pk_hex = w.public_key.hex()
            bal = session.chain.balances.get(pk_hex, 0.0)
            nonce = session.chain.expected_nonces.get(pk_hex, 0)
            print(
                f"    - {w.name:<10} [{w.scheme_type:<5}] "
                f"bal={bal:>7.2f}  next_nonce={nonce}  pub={pk_hex[:16]}..."
            )


# ---------------------------------------------------------------------------
# Persistent Live Session State
# ---------------------------------------------------------------------------


@dataclass
class Wallet:
    """In-memory wallet holding a keypair for ECDSA or EdDSA."""

    name: str
    scheme_type: str  # "ECDSA" or "EdDSA"
    private_key: bytes
    public_key: bytes


class SessionState:
    """Shared state across all interactive menus."""

    def __init__(self, preload_demo: bool = True) -> None:
        self.ecdsa = ECDSAScheme()
        self.eddsa = EdDSAScheme()
        self.wallets: Dict[str, Wallet] = {}
        self.mempool: List[Transaction] = []
        self.chain: DualSchemeBlockchain = DualSchemeBlockchain(
            difficulty=2,
            schemes={"ECDSA": self.ecdsa, "EdDSA": self.eddsa},
            enforce_nonces=True,
            enforce_low_s=False,
        )
        if preload_demo:
            self.preload_sample_state()

    def scheme_for(self, scheme_type: str):
        return self.ecdsa if scheme_type == "ECDSA" else self.eddsa

    def find_wallet_by_pub(self, pub_hex: str) -> Optional[Wallet]:
        for wallet in self.wallets.values():
            if wallet.public_key.hex() == pub_hex:
                return wallet
        return None

    def label_for(self, pub_or_addr: str) -> str:
        wallet = self.find_wallet_by_pub(pub_or_addr)
        if wallet is not None:
            return f"{wallet.name} ({wallet.scheme_type})"
        if len(pub_or_addr) > 20:
            return f"{pub_or_addr[:16]}..."
        return pub_or_addr

    def create_wallet(
        self, name: str, scheme_type: str, initial_balance: float = 100.0
    ) -> Wallet:
        scheme = self.scheme_for(scheme_type)
        priv, pub = scheme.generate_keypair()
        wallet = Wallet(
            name=name,
            scheme_type=scheme_type,
            private_key=priv,
            public_key=pub,
        )
        self.wallets[name] = wallet
        self.chain.balances[pub.hex()] = float(initial_balance)
        return wallet

    def seed_demo_wallets(self) -> List[Wallet]:
        """Quick-create 8 mixed wallets (4 ECDSA + 4 EdDSA)."""
        seeded: List[Wallet] = []
        specs = [
            ("Alice", "ECDSA", 500.0),
            ("Bob", "EdDSA", 420.0),
            ("Charlie", "ECDSA", 310.0),
            ("Diana", "EdDSA", 280.0),
            ("Eve", "ECDSA", 195.0),
            ("Frank", "EdDSA", 160.0),
            ("Grace", "ECDSA", 240.0),
            ("Heidi", "EdDSA", 185.0),
        ]
        for name, scheme_type, balance in specs:
            if name not in self.wallets:
                seeded.append(self.create_wallet(name, scheme_type, balance))
        return seeded

    def _make_signed_tx(
        self,
        sender: Wallet,
        recipient: Wallet,
        amount: float,
        ts: float,
    ) -> Transaction:
        tx = Transaction(
            sender=sender.public_key,
            recipient=recipient.public_key.hex(),
            amount=amount,
            account_nonce=self.suggested_nonce(sender.public_key),
            timestamp=ts,
            scheme_type=sender.scheme_type,
        )
        tx.sign(sender.private_key, self.scheme_for(sender.scheme_type))
        return tx

    def preload_sample_state(self) -> None:
        """Populate 8 wallets, 5 mined dual-scheme blocks (15 txs), and 6 mempool txs."""
        self.seed_demo_wallets()
        w = self.wallets
        ts = time.time()

        # 5 mined dual-scheme blocks (3 mixed ECDSA + EdDSA transactions each)
        mined_blocks = [
            [("Alice", "Bob", 45.0, -300), ("Bob", "Charlie", 22.5, -295), ("Eve", "Diana", 18.0, -290)],
            [("Charlie", "Frank", 30.0, -240), ("Diana", "Grace", 15.5, -235), ("Frank", "Alice", 12.0, -230)],
            [("Grace", "Heidi", 27.0, -180), ("Heidi", "Bob", 9.5, -175), ("Alice", "Eve", 33.0, -170)],
            [("Bob", "Diana", 19.0, -120), ("Eve", "Grace", 14.0, -115), ("Charlie", "Heidi", 21.5, -110)],
            [("Diana", "Alice", 11.0, -60), ("Frank", "Charlie", 16.5, -55), ("Heidi", "Eve", 8.5, -50)],
        ]
        for block_specs in mined_blocks:
            txs = [
                self._make_signed_tx(w[src], w[dst], amt, ts + offset)
                for src, dst, amt, offset in block_specs
            ]
            self.chain.add_block(txs)

        # 6 pending mempool transactions (ready to inspect, Merkle-hash, or mine)
        pending_specs = [
            ("Alice", "Grace", 17.5, -25),
            ("Bob", "Heidi", 13.0, -20),
            ("Charlie", "Alice", 9.25, -15),
            ("Diana", "Frank", 14.75, -12),
            ("Eve", "Bob", 6.5, -8),
            ("Grace", "Diana", 20.0, -4),
        ]
        for src, dst, amt, offset in pending_specs:
            self.mempool.append(self._make_signed_tx(w[src], w[dst], amt, ts + offset))

    def suggested_nonce(self, sender_pub: bytes) -> int:
        """Return next expected nonce accounting for pending txs in the mempool."""
        pk_hex = sender_pub.hex()
        base = self.chain.expected_nonces.get(pk_hex, 0)
        pending = sum(1 for tx in self.mempool if tx.sender == sender_pub)
        return base + pending

    def reset_chain(
        self,
        difficulty: int,
        enforce_nonces: bool,
        enforce_low_s: bool,
    ) -> None:
        """Rebuild the chain from Genesis with new security/PoW settings."""
        preserved_balances = {
            w.public_key.hex(): 100.0 if w.name == "Alice" else 50.0
            for w in self.wallets.values()
        }
        self.chain = DualSchemeBlockchain(
            difficulty=difficulty,
            schemes={"ECDSA": self.ecdsa, "EdDSA": self.eddsa},
            enforce_nonces=enforce_nonces,
            enforce_low_s=enforce_low_s,
            initial_balances=preserved_balances,
        )
        self.mempool.clear()


def _select_wallet(session: SessionState, prompt_label: str) -> Optional[Wallet]:
    """Let user pick a wallet by 1-based index or exact name (case-insensitive)."""
    if not session.wallets:
        print(Style.warn("No wallets yet. Create one or choose 'Seed 3 demo wallets' first."))
        return None
    items = list(session.wallets.values())
    for idx, w in enumerate(items, start=1):
        bal = session.chain.balances.get(w.public_key.hex(), 0.0)
        print(
            f"  [{idx}] {w.name:<12} [{w.scheme_type:<5}] "
            f"bal={bal:.2f}  pub={w.public_key.hex()[:18]}..."
        )
    raw = _ask(f"{prompt_label}: ")
    if raw is None or not raw:
        return None
    if raw.isdigit():
        idx = int(raw)
        if 1 <= idx <= len(items):
            return items[idx - 1]
    for w in items:
        if w.name.lower() == raw.lower():
            return w
    print(Style.err(f"Unknown wallet selection: {raw!r}"))
    return None


def _run_submenu(
    section: str,
    title: str,
    subtitle: str,
    items: List[Tuple[str, str, Callable[[], None]]],
    session: SessionState,
) -> bool:
    """Reusable Linux-like submenu loop. Returns False if user entered exit/quit."""
    dispatch = {key: fn for key, _, fn in items}
    while True:
        _box_header(title, subtitle)
        for key, label, _ in items:
            print(f"  {Style.key(f'[{key}]')} {label}")
        print(f"  {Style.key('[0]')} Back to main menu")

        cmd = _linux_prompt(section)
        if cmd is None or cmd.lower() in ("exit", "quit", "q"):
            return False
        lower = cmd.lower()
        if lower in ("0", "back", ".."):
            return True
        if lower in ("clear", "cls"):
            _clear_screen()
            continue
        if lower in ("help", "?"):
            _print_help()
            continue
        if lower == "status":
            _print_status(session)
            _pause()
            continue
        if cmd in dispatch:
            dispatch[cmd]()
            _pause()
        else:
            print(Style.err(f"Unknown command or option: {cmd!r} (type 'help')"))


# ---------------------------------------------------------------------------
# Menu 1: Wallets & Keys
# ---------------------------------------------------------------------------


def _wallet_create_flow(session: SessionState, scheme_type: str) -> None:
    name = _ask(f"Wallet name ({scheme_type}): ")
    if not name:
        print(Style.warn("Cancelled."))
        return
    if name in session.wallets:
        print(Style.warn(f"Wallet {name!r} already exists; overwriting."))
    bal_raw = _ask("Starting balance [100.0]: ")
    if bal_raw is None:
        return
    try:
        balance = float(bal_raw) if bal_raw else 100.0
    except ValueError:
        print(Style.err("Invalid balance; defaulting to 100.0"))
        balance = 100.0

    w = session.create_wallet(name, scheme_type, balance)
    print(Style.ok(f"\n[OK] Created {w.scheme_type} wallet '{w.name}'"))
    print(f"  Private key ({len(w.private_key)}B) : {w.private_key.hex()}")
    print(f"  Public key  ({len(w.public_key)}B) : {w.public_key.hex()}")
    print(f"  Start balance    : {balance:.2f}")


def _wallet_seed_demo(session: SessionState) -> None:
    created = session.seed_demo_wallets()
    if not created:
        print(Style.warn("All 8 demo wallets (Alice..Heidi) already exist."))
        return
    print(Style.ok(f"[OK] Seeded {len(created)} demo wallet(s):"))
    for w in created:
        bal = session.chain.balances.get(w.public_key.hex(), 0.0)
        print(
            f"  - {w.name:<8} [{w.scheme_type:<5}] "
            f"pub={len(w.public_key)}B  bal={bal:.2f}  {w.public_key.hex()[:24]}..."
        )


def _wallet_list(session: SessionState) -> None:
    _banner("WALLET DIRECTORY")
    if not session.wallets:
        print(Style.warn("No wallets yet."))
        return
    print(
        f"{'Name':<10} | {'Scheme':<6} | {'Pub(B)':>6} | {'Nonce':>5} | "
        f"{'Balance':>8} | Public Key (prefix)"
    )
    print("-" * BOX_WIDTH)
    for w in session.wallets.values():
        pk_hex = w.public_key.hex()
        bal = session.chain.balances.get(pk_hex, 0.0)
        nonce = session.chain.expected_nonces.get(pk_hex, 0)
        print(
            f"{w.name:<10} | {w.scheme_type:<6} | {len(w.public_key):>6} | "
            f"{nonce:>5} | {bal:>8.2f} | {pk_hex[:24]}..."
        )


def _wallet_sign_verify_message(session: SessionState) -> None:
    _banner("CUSTOM MESSAGE SIGN & VERIFY")
    wallet = _select_wallet(session, "Select signing wallet")
    if wallet is None:
        return
    msg_text = _ask("Message to sign [Hello ARMO M1 SSI]: ")
    if msg_text is None:
        return
    msg_bytes = (msg_text or "Hello ARMO M1 SSI").encode("utf-8")

    scheme = session.scheme_for(wallet.scheme_type)
    t0 = time.perf_counter()
    sig = scheme.sign(wallet.private_key, msg_bytes)
    sign_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    valid = scheme.verify(wallet.public_key, msg_bytes, sig)
    verify_ms = (time.perf_counter() - t1) * 1000.0

    tampered_valid = scheme.verify(wallet.public_key, msg_bytes + b"!", sig)

    print(f"\n  Wallet      : {wallet.name} ({wallet.scheme_type})")
    print(f"  Message     : {msg_bytes.decode('utf-8')!r} ({len(msg_bytes)} bytes)")
    print(f"  Signature   : {len(sig)} bytes | {sig.hex()[:48]}...")
    print(f"  Sign time   : {sign_ms:.3f} ms")
    print(f"  Verify      : {Style.ok(str(valid))} ({verify_ms:.3f} ms)")
    print(f"  Tampered    : {Style.ok(str(tampered_valid)) if not tampered_valid else Style.err(str(tampered_valid))} (appended '!')")

    if wallet.scheme_type == "EdDSA":
        a_scalar, prefix = expand_private_key(wallet.private_key)
        print("\n  Ed25519 RFC 8032 key expansion:")
        print(f"    clamped scalar a : bit_length={a_scalar.bit_length()}, a%8={a_scalar % 8}")
        print(f"    nonce prefix     : {prefix.hex()[:32]}...")


def menu_wallets(session: SessionState) -> bool:
    return _run_submenu(
        section="~/wallets",
        title="1. WALLETS & KEYS",
        subtitle="ECDSA (secp256k1, 33B pub) & EdDSA (Ed25519, 32B pub)",
        items=[
            ("1", "Create ECDSA wallet (secp256k1)", lambda: _wallet_create_flow(session, "ECDSA")),
            ("2", "Create EdDSA wallet (Ed25519)", lambda: _wallet_create_flow(session, "EdDSA")),
            ("3", "Quick-seed 8 demo wallets (Alice..Heidi, ECDSA + EdDSA)", lambda: _wallet_seed_demo(session)),
            ("4", "List all wallets, nonces & balances", lambda: _wallet_list(session)),
            ("5", "Sign & verify a custom message (inspect Ed25519 clamping)", lambda: _wallet_sign_verify_message(session)),
        ],
        session=session,
    )


# ---------------------------------------------------------------------------
# Menu 2: Transactions & Mempool
# ---------------------------------------------------------------------------


def _tx_create(session: SessionState) -> None:
    _banner("CREATE & SIGN TRANSACTION")
    if not session.wallets:
        print(Style.warn("No wallets yet. Auto-seeding Alice, Bob, and Charlie..."))
        _wallet_seed_demo(session)

    print("Sender:")
    sender = _select_wallet(session, "Select sender wallet")
    if sender is None:
        return

    print("\nRecipient (choose wallet OR enter a custom address string):")
    items = list(session.wallets.values())
    for idx, w in enumerate(items, start=1):
        print(f"  [{idx}] {w.name:<12} [{w.scheme_type:<5}] pub={w.public_key.hex()[:18]}...")
    rec_raw = _ask("Recipient (number, name, or address): ")
    if not rec_raw:
        print(Style.warn("Cancelled."))
        return
    recipient = rec_raw
    if rec_raw.isdigit() and 1 <= int(rec_raw) <= len(items):
        recipient = items[int(rec_raw) - 1].public_key.hex()
    else:
        for w in items:
            if w.name.lower() == rec_raw.lower():
                recipient = w.public_key.hex()
                break

    amt_raw = _ask("Amount [10.0]: ")
    if amt_raw is None:
        return
    try:
        amount = float(amt_raw) if amt_raw else 10.0
    except ValueError:
        print(Style.err("Invalid amount."))
        return

    suggested = session.suggested_nonce(sender.public_key)
    nonce_raw = _ask(f"account_nonce [{suggested}]: ")
    if nonce_raw is None:
        return
    try:
        acct_nonce = int(nonce_raw) if nonce_raw else suggested
    except ValueError:
        print(Style.err("Invalid account_nonce."))
        return

    tx = Transaction(
        sender=sender.public_key,
        recipient=recipient,
        amount=amount,
        account_nonce=acct_nonce,
        timestamp=time.time(),
        scheme_type=sender.scheme_type,
    )
    scheme = session.scheme_for(sender.scheme_type)
    try:
        tx.sign(sender.private_key, scheme)
    except ValueError as exc:
        print(Style.err(f"[FAIL] Could not sign transaction: {exc}"))
        return

    session.mempool.append(tx)
    txid = hashlib.sha256(tx.to_full_bytes()).hexdigest()
    print(Style.ok("\n[OK] Transaction signed and queued in mempool!"))
    print(f"  {sender.name} -> {session.label_for(recipient)} | amount={amount:.2f} | nonce={acct_nonce}")
    print(f"  scheme : {tx.scheme_type} | sig={len(tx.signature)}B | txid={txid[:32]}...")


def _tx_list_mempool(session: SessionState) -> None:
    _banner(f"MEMPOOL ({len(session.mempool)} pending transaction(s))")
    if not session.mempool:
        print(Style.dim("  (mempool is empty)"))
        return
    for idx, tx in enumerate(session.mempool, start=1):
        txid = hashlib.sha256(tx.to_full_bytes()).hexdigest()
        sig_hex = tx.signature.hex()[:16] + "..." if tx.signature else "UNSIGNED"
        print(
            f"  [{idx}] {tx.scheme_type:<5} | {session.label_for(tx.sender.hex())} -> "
            f"{session.label_for(tx.recipient)} | amt={tx.amount:.2f} | nonce={tx.account_nonce}"
        )
        print(f"      txid={txid[:32]}...  sig={sig_hex}")


def _tx_inspect_verify(session: SessionState) -> None:
    _banner("INSPECT & VERIFY TRANSACTION")
    if not session.mempool:
        print(Style.warn("Mempool is empty. Create a transaction first."))
        return
    _tx_list_mempool(session)
    raw = _ask("\nSelect tx number [1]: ")
    if raw is None:
        return
    idx = int(raw) - 1 if raw.isdigit() else 0
    if not (0 <= idx < len(session.mempool)):
        print(Style.err("Invalid transaction index."))
        return
    tx = session.mempool[idx]
    scheme = session.scheme_for(tx.scheme_type)
    ok = tx.verify(scheme)
    raw_unsigned = tx.to_bytes()
    raw_full = tx.to_full_bytes()
    txid = hashlib.sha256(raw_full).hexdigest()

    print(f"\n  Scheme          : {tx.scheme_type}")
    print(f"  Signature valid : {Style.ok('True') if ok else Style.err('False')}")
    print(f"  txid (SHA-256)  : {txid}")
    print(f"  to_bytes()      : ({len(raw_unsigned)}B, signed payload, NO signature)")
    print(f"    {raw_unsigned.decode('utf-8')}")
    print(f"  to_full_bytes() : ({len(raw_full)}B, hashed for txid/Merkle, WITH signature)")


def _tx_merkle_root(session: SessionState) -> None:
    _banner("MEMPOOL MERKLE TREE ROOT")
    if not session.mempool:
        print(Style.warn("Mempool is empty (empty root = SHA-256(b''))."))
    root = MerkleTree(session.mempool).get_root().hex()
    print(f"  Transactions : {len(session.mempool)}")
    print(f"  Merkle root  : {root}")


def _tx_clear_mempool(session: SessionState) -> None:
    count = len(session.mempool)
    session.mempool.clear()
    print(Style.ok(f"[OK] Cleared {count} transaction(s) from mempool."))


def menu_transactions(session: SessionState) -> bool:
    return _run_submenu(
        section="~/tx",
        title="2. TRANSACTIONS & MEMPOOL",
        subtitle="Create, sign, inspect, verify & hash dual-scheme transactions",
        items=[
            ("1", "Create & sign a new transaction (queues in mempool)", lambda: _tx_create(session)),
            ("2", "List pending mempool transactions", lambda: _tx_list_mempool(session)),
            ("3", "Verify a tx & inspect to_bytes() / to_full_bytes()", lambda: _tx_inspect_verify(session)),
            ("4", "Compute current mempool Merkle root", lambda: _tx_merkle_root(session)),
            ("5", "Clear mempool", lambda: _tx_clear_mempool(session)),
        ],
        session=session,
    )


# ---------------------------------------------------------------------------
# Menu 3: Blockchain & PoW Mining
# ---------------------------------------------------------------------------


def _chain_mine_mempool(session: SessionState) -> None:
    _banner("MINE MEMPOOL BLOCK")
    if not session.mempool:
        print(Style.warn("Mempool is empty. Add transactions first or use 'Quick-mine demo block'."))
        return
    t0 = time.perf_counter()
    try:
        block = session.chain.add_block(list(session.mempool))
    except ValueError as exc:
        print(Style.err(f"[FAIL] Block rejected: {exc}"))
        return
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    tx_count = len(session.mempool)
    session.mempool.clear()

    print(Style.ok(f"[OK] Mined Block #{block.index} with {tx_count} tx(s) in {elapsed_ms:.1f} ms"))
    print(f"  prev_hash   : {block.prev_hash[:32]}...")
    print(f"  merkle_root : {block.merkle_root[:32]}...")
    print(f"  pow_nonce   : {block.pow_nonce} (difficulty={session.chain.difficulty})")
    print(f"  block_hash  : {block.block_hash}")
    print(f"  Chain valid : {Style.ok(str(session.chain.validate_chain()))}")


def _chain_quick_mine_dual(session: SessionState) -> None:
    _banner("QUICK-MINE DUAL-SCHEME BLOCK (ECDSA + EdDSA)")
    if "Alice" not in session.wallets or "Bob" not in session.wallets:
        session.seed_demo_wallets()
    alice = session.wallets["Alice"]
    bob = session.wallets["Bob"]
    ts = time.time()

    tx_ec = Transaction(
        alice.public_key,
        bob.public_key.hex(),
        20.0,
        session.suggested_nonce(alice.public_key),
        ts,
        "ECDSA",
    )
    tx_ec.sign(alice.private_key, session.ecdsa)

    tx_ed = Transaction(
        bob.public_key,
        alice.public_key.hex(),
        7.5,
        session.suggested_nonce(bob.public_key),
        ts + 0.1,
        "EdDSA",
    )
    tx_ed.sign(bob.private_key, session.eddsa)

    t0 = time.perf_counter()
    block = session.chain.add_block([tx_ec, tx_ed])
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    print(Style.ok(f"[OK] Mined Block #{block.index} (1 ECDSA + 1 EdDSA) in {elapsed_ms:.1f} ms"))
    print(f"  ECDSA sig size : {len(tx_ec.signature)}B | Alice -> Bob (20.0, nonce={tx_ec.account_nonce})")
    print(f"  EdDSA sig size : {len(tx_ed.signature)}B | Bob   -> Alice (7.5, nonce={tx_ed.account_nonce})")
    print(f"  merkle_root    : {block.merkle_root[:32]}...")
    print(f"  pow_nonce      : {block.pow_nonce} (difficulty={session.chain.difficulty})")
    print(f"  block_hash     : {block.block_hash}")
    print(f"  Chain valid    : {Style.ok(str(session.chain.validate_chain()))}")


def _chain_inspect(session: SessionState) -> None:
    _banner(f"BLOCKCHAIN EXPLORER ({len(session.chain.chain)} block(s))")
    for block in session.chain.chain:
        tag = "GENESIS" if block.index == 0 else f"BLOCK #{block.index}"
        print(f"\n  [{tag}] txs={len(block.transactions)}  pow_nonce={block.pow_nonce}")
        print(f"    hash   : {block.block_hash}")
        print(f"    prev   : {block.prev_hash[:32]}...")
        print(f"    merkle : {block.merkle_root[:32]}...")
        for i, tx in enumerate(block.transactions, start=1):
            print(
                f"      tx#{i} [{tx.scheme_type:<5}] "
                f"{session.label_for(tx.sender.hex())} -> {session.label_for(tx.recipient)} "
                f"| amt={tx.amount:.2f} | nonce={tx.account_nonce}"
            )


def _chain_validate(session: SessionState) -> None:
    _banner("FULL CHAIN VALIDATION")
    t0 = time.perf_counter()
    ok = session.chain.validate_chain()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    status = Style.ok("[OK] VALID") if ok else Style.err("[FAIL] INVALID")
    print(f"  Result     : {status} ({elapsed_ms:.2f} ms)")
    print(f"  Checked    : genesis, indices, prev_hash, PoW, Merkle roots,")
    print(f"               dual-scheme signatures (low_s={session.chain.enforce_low_s}),")
    print(f"               account nonces (enforce_nonces={session.chain.enforce_nonces})")


def _chain_tamper_demo(session: SessionState) -> None:
    _banner("LIVE TAMPER DETECTION TEST")
    if len(session.chain.chain) < 2 or not session.chain.chain[1].transactions:
        print(Style.warn("Need at least one mined non-genesis block. Run option [2] first."))
        return
    tx = session.chain.chain[1].transactions[0]
    original_amount = tx.amount

    print(f"  Before tamper -> validate_chain() : {Style.ok(str(session.chain.validate_chain()))}")
    tx.amount = original_amount + 999999.0
    tampered_valid = session.chain.validate_chain()
    print(
        f"  Mutated tx.amount ({original_amount:.2f} -> {tx.amount:.2f}) -> "
        f"validate_chain() : {Style.err(str(tampered_valid)) if not tampered_valid else Style.warn(str(tampered_valid))}"
    )
    # Restore so the user's session chain stays intact.
    tx.amount = original_amount
    print(f"  Restored tx.amount ({original_amount:.2f}) -> validate_chain() : {Style.ok(str(session.chain.validate_chain()))}")


def _chain_configure(session: SessionState) -> None:
    _banner("CHAIN SECURITY & PoW SETTINGS")
    print(
        f"  Current: difficulty={session.chain.difficulty}, "
        f"enforce_nonces={session.chain.enforce_nonces}, "
        f"enforce_low_s={session.chain.enforce_low_s}"
    )
    diff_raw = _ask(f"New PoW difficulty 1-5 [{session.chain.difficulty}]: ")
    if diff_raw is None:
        return
    difficulty = session.chain.difficulty
    if diff_raw:
        if diff_raw.isdigit() and 1 <= int(diff_raw) <= 5:
            difficulty = int(diff_raw)
        else:
            print(Style.err("Difficulty must be between 1 and 5; keeping current."))

    nonces_raw = _ask(f"Enforce account_nonce anti-replay? (y/n) [{'y' if session.chain.enforce_nonces else 'n'}]: ")
    if nonces_raw is None:
        return
    enforce_nonces = session.chain.enforce_nonces
    if nonces_raw.lower() in ("y", "yes", "true", "1"):
        enforce_nonces = True
    elif nonces_raw.lower() in ("n", "no", "false", "0"):
        enforce_nonces = False

    lows_raw = _ask(f"Enforce ECDSA low-s (BIP 62/146)? (y/n) [{'y' if session.chain.enforce_low_s else 'n'}]: ")
    if lows_raw is None:
        return
    enforce_low_s = session.chain.enforce_low_s
    if lows_raw.lower() in ("y", "yes", "true", "1"):
        enforce_low_s = True
    elif lows_raw.lower() in ("n", "no", "false", "0"):
        enforce_low_s = False

    reset_raw = _ask("Reset chain from Genesis with these settings? (y/N): ")
    if reset_raw and reset_raw.lower() in ("y", "yes"):
        session.reset_chain(difficulty, enforce_nonces, enforce_low_s)
        print(Style.ok("[OK] Chain reset from Genesis with updated settings."))
    else:
        session.chain.difficulty = difficulty
        session.chain.enforce_nonces = enforce_nonces
        session.chain.enforce_low_s = enforce_low_s
        print(Style.ok("[OK] Settings updated in place."))


def menu_blockchain(session: SessionState) -> bool:
    return _run_submenu(
        section="~/chain",
        title="3. BLOCKCHAIN & PoW MINING",
        subtitle="Dual-scheme block mining, explorer, validation & tamper tests",
        items=[
            ("1", "Mine all pending mempool transactions into a block", lambda: _chain_mine_mempool(session)),
            ("2", "Quick-mine a dual-scheme demo block (ECDSA + EdDSA)", lambda: _chain_quick_mine_dual(session)),
            ("3", "Inspect full blockchain (Genesis -> tip)", lambda: _chain_inspect(session)),
            ("4", "Run full validate_chain() audit", lambda: _chain_validate(session)),
            ("5", "Live tamper simulation (break & restore a block)", lambda: _chain_tamper_demo(session)),
            ("6", "Configure PoW difficulty / enforce_nonces / enforce_low_s", lambda: _chain_configure(session)),
        ],
        session=session,
    )


# ---------------------------------------------------------------------------
# Menu 4: Security Attacks (Phase D)
# ---------------------------------------------------------------------------


def demo_attack_1() -> None:
    run_nonce_reuse_attack(verbose=True)
    run_biased_nonce_attack(verbose=True)


def demo_attack_2() -> None:
    run_malleability_attack(verbose=True)


def demo_attack_3() -> None:
    run_replay_demo(verbose=True)


def _run_all_attacks() -> None:
    demo_attack_1()
    print()
    demo_attack_2()
    print()
    demo_attack_3()


def menu_attacks(session: SessionState) -> bool:
    return _run_submenu(
        section="~/attacks",
        title="4. SECURITY ATTACKS LAB (PHASE D)",
        subtitle="Live exploits, countermeasures & ECDSA vs. EdDSA contrast",
        items=[
            ("1", "Attack 1A — ECDSA Nonce Reuse (key recovery + forgery)", lambda: run_nonce_reuse_attack(verbose=True)),
            ("2", "Attack 1B — ECDSA Biased & Weak-PRNG Nonce Recovery", lambda: run_biased_nonce_attack(verbose=True)),
            ("3", "Attack 2  — ECDSA (r, s) Malleability + low-s Fix (+ EdDSA)", demo_attack_2),
            ("4", "Attack 3  — Transaction Replay + account_nonce Fix (Both)", demo_attack_3),
            ("5", "Run ALL security attacks (1A + 1B + 2 + 3)", _run_all_attacks),
        ],
        session=session,
    )


# ---------------------------------------------------------------------------
# Menu 5: Verification Tests & RFC Vectors
# ---------------------------------------------------------------------------


def _run_test_script(rel_path: str) -> bool:
    path = ROOT_DIR / rel_path
    if not path.exists():
        print(Style.warn(f"[SKIP] {rel_path} does not exist yet."))
        return False
    _banner(f"RUNNING: python {rel_path}")
    sys.stdout.flush()
    t0 = time.perf_counter()
    proc = subprocess.run([sys.executable, str(path)], cwd=str(ROOT_DIR))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode == 0:
        print(Style.ok(f"\n[OK] {rel_path} passed in {elapsed_ms:.1f} ms"))
        return True
    print(Style.err(f"\n[FAIL] {rel_path} exited with code {proc.returncode}"))
    return False


def _run_all_tests() -> bool:
    suites = [
        "tests/test_rfc6979.py",
        "tests/test_rfc8032.py",
        "tests/test_attacks.py",
    ]
    if (ROOT_DIR / "tests" / "test_blockchain.py").exists():
        suites.append("tests/test_blockchain.py")

    results: List[Tuple[str, bool]] = []
    for rel in suites:
        results.append((rel, _run_test_script(rel)))

    _box_header("TEST SUITE SUMMARY")
    for rel, ok in results:
        tag = Style.ok("[PASS]") if ok else Style.err("[FAIL]")
        print(f"  {tag}  {rel}")
    return all(ok for _, ok in results)


def menu_tests(session: SessionState) -> bool:
    return _run_submenu(
        section="~/tests",
        title="5. VERIFICATION TESTS & RFC VECTORS",
        subtitle="Subprocess runners for Akram, Adlane & Yasser test suites",
        items=[
            ("1", "tests/test_rfc6979.py  (Akram — secp256k1 & RFC 6979)", lambda: _run_test_script("tests/test_rfc6979.py")),
            ("2", "tests/test_rfc8032.py  (Adlane — Ed25519 & RFC 8032)", lambda: _run_test_script("tests/test_rfc8032.py")),
            ("3", "tests/test_attacks.py  (Yasser — Phase D attacks)", lambda: _run_test_script("tests/test_attacks.py")),
            ("4", "Run ALL available test suites + summary table", _run_all_tests),
        ],
        session=session,
    )


# ---------------------------------------------------------------------------
# Option 6: Performance Benchmarks (Phase E)
# ---------------------------------------------------------------------------


def _measure_ms(fn: Callable[[], Any], iterations: int) -> float:
    t0 = time.perf_counter()
    for _ in range(iterations):
        fn()
    return ((time.perf_counter() - t0) / iterations) * 1000.0


def demo_benchmarks() -> None:
    """Call Adem's benchmarks/run_benchmarks.py if present, else run a quick preview."""
    _banner("6. PERFORMANCE BENCHMARKS (ECDSA vs. EdDSA)")
    try:
        import benchmarks.run_benchmarks as bench_mod  # type: ignore[import-not-found]

        for entry in ("run_benchmarks", "run_all", "main"):
            fn = getattr(bench_mod, entry, None)
            if callable(fn):
                fn()
                return
    except ImportError:
        pass

    print("Note: benchmarks/run_benchmarks.py (Adem, Phase E) is not merged yet.")
    print("Running quick built-in ECDSA vs. EdDSA preview (pure Python, 20 iters):\n")

    msg = b"ARMO M1 SSI quick benchmark transaction payload"
    iters = 20

    ecdsa = ECDSAScheme()
    ec_priv, ec_pub = ecdsa.generate_keypair()
    ec_sig = ecdsa.sign(ec_priv, msg)

    eddsa = EdDSAScheme()
    ed_priv, ed_pub = eddsa.generate_keypair()
    ed_sig = eddsa.sign(ed_priv, msg)

    ec_kg = _measure_ms(ecdsa.generate_keypair, iters)
    ec_sign = _measure_ms(lambda: ecdsa.sign(ec_priv, msg), iters)
    ec_ver = _measure_ms(lambda: ecdsa.verify(ec_pub, msg, ec_sig), iters)

    ed_kg = _measure_ms(eddsa.generate_keypair, iters)
    ed_sign = _measure_ms(lambda: eddsa.sign(ed_priv, msg), iters)
    ed_ver = _measure_ms(lambda: eddsa.verify(ed_pub, msg, ed_sig), iters)

    print(
        f"{'Scheme':<18} | {'Keygen (ms)':>11} | {'Sign (ms)':>9} | "
        f"{'Verify (ms)':>11} | {'Pub (B)':>7} | {'Sig (B)':>7}"
    )
    print("-" * BOX_WIDTH)
    print(
        f"{'ECDSA secp256k1':<18} | {ec_kg:>11.3f} | {ec_sign:>9.3f} | "
        f"{ec_ver:>11.3f} | {len(ec_pub):>7} | {len(ec_sig):>7}"
    )
    print(
        f"{'EdDSA Ed25519':<18} | {ed_kg:>11.3f} | {ed_sign:>9.3f} | "
        f"{ed_ver:>11.3f} | {len(ed_pub):>7} | {len(ed_sig):>7}"
    )
    print(
        "\nCaveat: Ed25519 uses extended projective coords + 4-bit base table + "
        "Shamir's trick,\n        while secp256k1 currently uses affine coordinates."
    )


# ---------------------------------------------------------------------------
# Option 7 / --demo-all: Full End-to-End Oral Defense Walkthrough
# ---------------------------------------------------------------------------


def demo_create_wallets(state: Dict[str, Any]) -> None:
    _banner("1. WALLET CREATION — ECDSA (secp256k1) & EdDSA (Ed25519)")
    ecdsa = ECDSAScheme()
    eddsa = EdDSAScheme()
    ec_priv, ec_pub = ecdsa.generate_keypair()
    ed_priv, ed_pub = eddsa.generate_keypair()
    state["wallets"] = {
        "alice_ecdsa": (ec_priv, ec_pub),
        "bob_eddsa": (ed_priv, ed_pub),
    }
    print("ECDSA backend       : crypto.ecdsa (secp256k1)")
    print(f"Alice (ECDSA) priv  : {len(ec_priv)} bytes | {ec_priv.hex()[:32]}...")
    print(f"Alice (ECDSA) pub   : {len(ec_pub)} bytes | {ec_pub.hex()[:32]}... (compressed)")
    print(f"Bob   (EdDSA) seed  : {len(ed_priv)} bytes | {ed_priv.hex()[:32]}...")
    print(f"Bob   (EdDSA) pub   : {len(ed_pub)} bytes | {ed_pub.hex()[:32]}... (compressed)")


def demo_dual_scheme_block(state: Dict[str, Any]) -> None:
    _banner("2. DUAL-SCHEME BLOCK MINING & FULL CHAIN VALIDATION")
    if "wallets" not in state:
        demo_create_wallets(state)

    ecdsa = ECDSAScheme()
    eddsa = EdDSAScheme()
    alice_priv, alice_pub = state["wallets"]["alice_ecdsa"]
    bob_priv, bob_pub = state["wallets"]["bob_eddsa"]
    ts = time.time()

    tx_ec = Transaction(alice_pub, bob_pub.hex(), 20.0, 0, ts, "ECDSA")
    tx_ec.sign(alice_priv, ecdsa)
    tx_ed = Transaction(bob_pub, alice_pub.hex(), 7.5, 0, ts + 0.1, "EdDSA")
    tx_ed.sign(bob_priv, eddsa)

    chain = DualSchemeBlockchain(
        difficulty=2,
        enforce_nonces=True,
        enforce_low_s=False,
        initial_balances={alice_pub.hex(): 100.0, bob_pub.hex(): 50.0},
    )
    block = chain.add_block([tx_ec, tx_ed])
    is_valid = chain.validate_chain()

    print(f"Block index         : {block.index}")
    print(f"Transactions        : {len(block.transactions)} (1 ECDSA + 1 EdDSA)")
    print(f"ECDSA sig size      : {len(tx_ec.signature)} bytes")
    print(f"EdDSA sig size      : {len(tx_ed.signature)} bytes")
    print(f"Merkle root         : {block.merkle_root[:32]}...")
    print(f"Prev hash           : {block.prev_hash[:32]}...")
    print(f"PoW nonce           : {block.pow_nonce} (difficulty={chain.difficulty})")
    print(f"Block hash          : {block.block_hash}")
    print(f"Full chain valid?   : {is_valid}")
    print(
        f"Updated balances    : Alice={chain.balances[alice_pub.hex()]:.1f}, "
        f"Bob={chain.balances[bob_pub.hex()]:.1f}"
    )


def run_all_demos() -> None:
    """Execute Steps 1 -> 6 sequentially without prompting (ideal for testing/logs)."""
    state: Dict[str, Any] = {}
    demo_create_wallets(state)
    demo_dual_scheme_block(state)
    demo_attack_1()
    demo_attack_2()
    demo_attack_3()
    demo_benchmarks()
    _banner("END-TO-END DEMO COMPLETE")


# ---------------------------------------------------------------------------
# Main Linux-Style Shell Menu
# ---------------------------------------------------------------------------


def interactive_menu(preload_demo: bool = True) -> None:
    session = SessionState(preload_demo=preload_demo)
    while True:
        _box_header(
            "ARMO M1 SSI — DUAL-SCHEME BLOCKCHAIN CONSOLE",
            "ECDSA (secp256k1) + EdDSA (Ed25519)  |  Branch: yasser",
        )
        _status_bar(session)
        print()
        print(f"  {Style.key('[1]')} Wallets & Keys        {Style.dim('(create, seed, list, sign/verify)')}")
        print(f"  {Style.key('[2]')} Transactions & Mempool {Style.dim('(create, inspect, verify, Merkle)')}")
        print(f"  {Style.key('[3]')} Blockchain & Mining    {Style.dim('(mine, explore, validate, tamper)')}")
        print(f"  {Style.key('[4]')} Security Attacks Lab   {Style.dim('(Attacks 1A, 1B, 2, 3 + fixes)')}")
        print(f"  {Style.key('[5]')} Tests & RFC Vectors    {Style.dim('(RFC 6979, RFC 8032, Phase D)')}")
        print(f"  {Style.key('[6]')} Performance Benchmarks {Style.dim('(ECDSA vs. EdDSA timing/sizes)')}")
        print(f"  {Style.key('[7]')} Full Demo Walkthrough  {Style.dim('(automated end-to-end 1 -> 6)')}")
        print(f"  {Style.key('[0]')} Exit")

        cmd = _linux_prompt("~")
        if cmd is None or cmd.lower() in ("0", "exit", "quit", "q"):
            print(Style.dim("Session closed."))
            break

        lower = cmd.lower()
        if lower in ("clear", "cls"):
            _clear_screen()
        elif lower in ("help", "?"):
            _print_help()
            _pause()
        elif lower == "status":
            _print_status(session)
            _pause()
        elif cmd == "1":
            if not menu_wallets(session):
                break
        elif cmd == "2":
            if not menu_transactions(session):
                break
        elif cmd == "3":
            if not menu_blockchain(session):
                break
        elif cmd == "4":
            if not menu_attacks(session):
                break
        elif cmd == "5":
            if not menu_tests(session):
                break
        elif cmd == "6":
            demo_benchmarks()
            _pause()
        elif cmd == "7":
            run_all_demos()
            _pause()
        else:
            print(Style.err(f"Unknown command or option: {cmd!r} (type 'help')"))


def _build_parser() -> argparse.ArgumentParser:
    """Build Linux-style CLI argument parser with -h/--help and direct flags."""
    epilog = (
        "interactive console commands:\n"
        "  <number>        Select a menu entry\n"
        "  status          Print live wallets, mempool, and chain status\n"
        "  clear / cls     Clear the terminal screen\n"
        "  help / ?        Show interactive command help\n"
        "  back / ..       Return to the parent menu (same as 0)\n"
        "  exit / quit / q Exit the console\n"
        "\n"
        "examples:\n"
        "  python main.py                  Launch interactive console\n"
        "  python main.py --demo-all       Run full oral-defense walkthrough\n"
        "  python main.py --attack 1a      Run ECDSA nonce-reuse key recovery\n"
        "  python main.py --attack all     Run all security attacks (1A,1B,2,3)\n"
        "  python main.py --tests          Run RFC 6979, RFC 8032 & attack tests\n"
        "  python main.py --bench          Run ECDSA vs. EdDSA benchmarks\n"
        "  python main.py --no-color       Disable ANSI colors"
    )
    parser = argparse.ArgumentParser(
        prog="main.py",
        description=(
            "ARMO M1 SSI — Dual-Scheme Blockchain Console "
            "(ECDSA secp256k1 + EdDSA Ed25519)"
        ),
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    action = parser.add_mutually_exclusive_group()
    action.add_argument(
        "--demo-all",
        action="store_true",
        help="run the full end-to-end defense walkthrough (steps 1 -> 6)",
    )
    action.add_argument(
        "--attack",
        choices=("1a", "1b", "1", "2", "3", "all"),
        help="run a specific Phase D security attack directly (1a, 1b, 1, 2, 3, all)",
    )
    action.add_argument(
        "--tests",
        action="store_true",
        help="run all available unit/RFC test suites and exit non-zero on failure",
    )
    action.add_argument(
        "--bench",
        action="store_true",
        help="run performance benchmarks (auto-hooks benchmarks/run_benchmarks.py)",
    )
    parser.add_argument(
        "--empty",
        action="store_true",
        help="start the interactive console empty instead of pre-loading demo wallets/txs/blocks",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="disable ANSI terminal colors",
    )
    return parser


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()
    Style.configure(force_no_color=args.no_color)

    if args.demo_all:
        run_all_demos()
    elif args.attack is not None:
        if args.attack == "1a":
            run_nonce_reuse_attack(verbose=True)
        elif args.attack == "1b":
            run_biased_nonce_attack(verbose=True)
        elif args.attack == "1":
            demo_attack_1()
        elif args.attack == "2":
            demo_attack_2()
        elif args.attack == "3":
            demo_attack_3()
        else:
            _run_all_attacks()
    elif args.tests:
        ok = _run_all_tests()
        if not ok:
            sys.exit(1)
    elif args.bench:
        demo_benchmarks()
    else:
        interactive_menu(preload_demo=not args.empty)


if __name__ == "__main__":
    main()
