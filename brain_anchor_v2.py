#!/usr/bin/env python3
"""
Level 0 Brain-Anchor PoC v2 (Hardened Reference Revision)
=========================================================
Demonstrator für deterministische Agenten-Governance am Point Zero:
- Invariante I1: Authorization / Chain of Intent (σ₀) & Safety-Fence-First
- Invariante I2: Atomicity & Isolation (Serialisierter Lock + einheitliches State-Bundle + Directory-fsync + Epochen-Check)
- Invariante I3: Idempotence (Atomares State+Leaf-Bundle verhindert Doppel-Commit bei Retry/Overlap/Crash)
- Invariante I4: Recovery Closure & Minus-Sink (R(Δ) inkl. Pre-/Post-Rename-Trennung & Reconciliation, 0 · 1 = -1)
- Deterministische Startup- & Recovery-Reconciliation (`reconcile_anchor_state`)
- Konsistenzprüfung zwischen `audit.log`, `anchor_state.json`, `heartbeat.lock` und Legacy-Mirrors (`verify_anchor_consistency`)
- Recovery in Epoche e + 1 via `recover_from_point_zero()` direkt in FLOW (0*1)

Hinweis zur Namensgebung:
Die Zustandsmatrix (DARK u=0, FLOW u=1, VACUUM u=-1) wurde in früheren Projektdokumenten
intern als "RFC 9882" referenziert. Dies ist eine reine Projektbezeichnung und nicht
identisch mit dem offiziellen IETF-Standard RFC 9882 (ML-DSA in CMS).

Scope-Hinweis:
Dieser PoC nutzt OS-File-Locking (`fcntl.flock` auf POSIX; `msvcrt.locking`-Fallback auf Windows),
atomares `os.replace()` und POSIX-Directory-`fsync` zur Demonstration der Invarianten auf einem
lokalen Host. Für Produktivsysteme mit unvertrauenswürdigem Host-OS oder harten
Stromausfall-Garantien ist Hardware-Fencing (TEE / HSM) erforderlich.

11/11-Test-Suite (4 Basis-Tests + 7 gehärtete Boundary-Tests):
1) FLOW & I3-Replay
2) VACUUM (-1) / Fail-Closed
3) Rollback R(Δ)
4) Recovery e + 1
5) I1 Boundary: Safety-Fence-First (Seal greift auch bei nicht-schreibbarem minus.sink)
6) I2 Boundary: Stale-Epoch / Mid-Flight-Seal stoppt ausstehenden Prepare-Commit
7) I3 Boundary: Überlappende/parallele identische Requests committen maximal einmal
8) I4 Boundary: Rename-Fehler (os.replace) räumt .tmp auf und lässt Grundzustand intakt
9) Post-Rename Boundary: Fehler/InterruptedError nach erfolgreichem Rename (kein falscher Rollback)
10) Crash-Reconciliation Boundary: Echter Child-Process-Exit direkt nach Rename + Reopen-Recovery
11) Recovery-Grenze Boundary: Unterbrochene Publikation zwischen Bundle, Lockfile und Audit-Log
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator

try:
    import fcntl  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]
    import msvcrt

HARDWARE_ID = "HW-a1d5491b0115"
INITIAL_STATE_HASH = "df47d79dbc88351d4443f77c13bb9e1183c4c7953b2da959207f7e59644b4d55"
GENESIS_PREV_HASH = "0" * 64

_PROCESS_LOCK = threading.RLock()
_LOCK_DEPTH = threading.local()

# Zählbarer Nachweis erfolgreicher Directory-fsync-Aufrufe (POSIX/Linux)
DIR_FSYNC_COUNT: int = 0


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _rfc6962_merkle_leaf(payload: str) -> str:
    """Bildet einen RFC-6962-Merkle-Leaf (0x00-Präfix + Payload) als SHA-256-Hex."""
    return hashlib.sha256(b"\x00" + payload.encode("utf-8")).hexdigest()


def _merkle_root_step(current_head: str, leaf_hash: str) -> str:
    """Berechnet den nächsten Merkle Root (0x01-Präfix + HEAD + Leaf)."""
    return hashlib.sha256(
        b"\x01" + current_head.encode("utf-8") + leaf_hash.encode("utf-8")
    ).hexdigest()


@contextmanager
def _anchor_mutex(base_dir: Path) -> Iterator[None]:
    """Serialisiert alle Gate-, Prepare-, Commit- und Recovery-Schritte (reentrant, I2/I3)."""
    base_dir.mkdir(parents=True, exist_ok=True)
    mutex_path = base_dir / "anchor.mutex"
    depth = getattr(_LOCK_DEPTH, "depth", 0)
    with _PROCESS_LOCK:
        if depth > 0:
            _LOCK_DEPTH.depth = depth + 1
            try:
                yield
            finally:
                _LOCK_DEPTH.depth = depth
            return
        with open(mutex_path, "a+", encoding="utf-8") as lock_file:
            if fcntl is not None:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            else:  # pragma: no cover - Windows fallback
                lock_file.seek(0)
                if lock_file.tell() == 0:
                    lock_file.write(" ")
                    lock_file.flush()
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_LOCK, 1)
            _LOCK_DEPTH.depth = 1
            try:
                yield
            finally:
                _LOCK_DEPTH.depth = 0
                if fcntl is not None:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
                else:  # pragma: no cover - Windows fallback
                    lock_file.seek(0)
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)


def _fsync_directory(dir_path: Path) -> bool:
    """
    Führt einen POSIX-Directory-fsync auf `dir_path` aus, um Rename-Einträge
    gegenüber dem OS-Dateisystem persistent zu machen.

    Hinweis:
    - Unter Linux/POSIX wird `os.fsync(dir_fd)` zwingend ausgeführt und über
      `DIR_FSYNC_COUNT` gezählt; echte I/O-Fehler propagieren.
    - Unter Windows (oder Dateisystemen, die `EINVAL`/`EBADF`/`ENOSYS` auf
      Directory-FDs liefern) wird dies sauber und dokumentiert übersprungen (`False`).
    """
    global DIR_FSYNC_COUNT
    if os.name == "nt":
        return False
    o_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    dir_fd = -1
    try:
        dir_fd = os.open(str(dir_path), o_flags)
        os.fsync(dir_fd)
        DIR_FSYNC_COUNT += 1
        return True
    except OSError as exc:
        if exc.errno in (errno.EINVAL, errno.EBADF, errno.ENOSYS):
            return False
        raise
    finally:
        if dir_fd >= 0:
            os.close(dir_fd)


def _atomic_write_text(
    target_path: Path,
    content: str,
    replace_fn: Callable[[Path, Path], None] = os.replace,
    dir_fsync_fn: Callable[[Path], bool] = _fsync_directory,
) -> None:
    """
    Invariante I2: Vorbereitung über .tmp mit Datei-fsync, atomares `replace_fn`,
    danach expliziter Directory-`fsync` auf `target_path.parent`.

    Wichtig: `.tmp` wird nur aufgeräumt, solange `replace_fn` noch nicht
    erfolgreich war; ein Fehler im Post-Rename-Directory-`fsync` propagiert
    unverändert, damit Aufrufer sauber zwischen Pre- und Post-Rename trennen können.
    """
    tmp_path = target_path.with_suffix(target_path.suffix + ".tmp")
    renamed = False
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        replace_fn(tmp_path, target_path)
        renamed = True
        dir_fsync_fn(target_path.parent)
    except BaseException:
        if not renamed:
            tmp_path.unlink(missing_ok=True)
        raise


def _atomic_write_json(
    target_path: Path,
    payload: dict | list,
    replace_fn: Callable[[Path, Path], None] = os.replace,
    dir_fsync_fn: Callable[[Path], bool] = _fsync_directory,
) -> None:
    _atomic_write_text(
        target_path,
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        replace_fn=replace_fn,
        dir_fsync_fn=dir_fsync_fn,
    )


def _read_audit_entries(audit_log_path: Path) -> list[dict]:
    """Liest alle nicht-leeren JSONL-Einträge aus `audit.log`."""
    if not audit_log_path.exists():
        return []
    entries: list[dict] = []
    for line in audit_log_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s:
            entries.append(json.loads(s))
    return entries


def _best_effort_audit_log(
    audit_log_path: Path,
    event: str,
    status: str,
    state_hash: str,
    epoch: int,
    ts: str | None = None,
) -> dict | None:
    """Schreibt die SHA-256-Hash-Kette in audit.log fort (best-effort nach Safety-Fence)."""
    try:
        if audit_log_path.exists():
            lines = [
                line.strip()
                for line in audit_log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        else:
            lines = []

        if not lines:
            seq = 1
            prev_hash = GENESIS_PREV_HASH
        else:
            last_line = lines[-1]
            last_entry = json.loads(last_line)
            seq = int(last_entry["seq"]) + 1
            prev_hash = hashlib.sha256(last_line.encode("utf-8")).hexdigest()

        entry = {
            "seq": seq,
            "event": event,
            "status": status,
            "epoch": epoch,
            "state_hash": state_hash,
            "prev_hash": prev_hash,
            "ts": ts or _utc_now_iso(),
        }
        with open(audit_log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return entry
    except OSError:
        return None


def _best_effort_minus_sink(base_dir: Path, intent: str, reason: str) -> str | None:
    """Invariante I4: Hardware-attribuierte Absorption in minus.sink (-1), best-effort."""
    record = f"-1::{HARDWARE_ID}::{intent[:16]}"
    entry = {
        "record": record,
        "hardware_id": HARDWARE_ID,
        "intent": intent,
        "reason": reason,
        "ts": _utc_now_iso(),
    }
    try:
        sink_path = base_dir / "minus.sink"
        with open(sink_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return record
    except OSError:
        return None


def _load_state_bundle(base_dir: Path) -> dict:
    bundle_path = base_dir / "anchor_state.json"
    if bundle_path.exists():
        return json.loads(bundle_path.read_text(encoding="utf-8"))
    # Fallback für Migration von v1-Verzeichnissen
    head_hash = (base_dir / "state.hash").read_text(encoding="utf-8").strip()
    processed_path = base_dir / "processed_leaves.json"
    processed = (
        json.loads(processed_path.read_text(encoding="utf-8"))
        if processed_path.exists()
        else []
    )
    lock_data = json.loads((base_dir / "heartbeat.lock").read_text(encoding="utf-8"))
    return {
        "state_hash": head_hash,
        "epoch": int(lock_data["epoch"]),
        "processed_leaves": processed,
    }


def _sync_legacy_mirrors(base_dir: Path, bundle: dict) -> list[str]:
    """Zieht `state.hash` und `processed_leaves.json` deterministisch auf `bundle` nach."""
    updated: list[str] = []
    expected_head = str(bundle["state_hash"])
    expected_leaves = list(bundle.get("processed_leaves", []))

    state_hash_path = base_dir / "state.hash"
    current_head = (
        state_hash_path.read_text(encoding="utf-8").strip()
        if state_hash_path.exists()
        else None
    )
    if current_head != expected_head:
        _atomic_write_text(state_hash_path, expected_head + "\n")
        updated.append("state.hash")

    leaves_path = base_dir / "processed_leaves.json"
    current_leaves = None
    if leaves_path.exists():
        try:
            current_leaves = json.loads(leaves_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            current_leaves = None
    if current_leaves != expected_leaves:
        _atomic_write_json(leaves_path, expected_leaves)
        updated.append("processed_leaves.json")

    return updated


def reconcile_anchor_state(base_dir: Path) -> dict:
    """
    Deterministische Startup- & Recovery-Reconciliation unter `_anchor_mutex`.

    Vergleicht das authoritative `anchor_state.json` mit:
      - `heartbeat.lock` (Epoche & Gate-Zustand)
      - Legacy-Mirrors (`state.hash`, `processed_leaves.json`)
      - letztem Eintrag in `audit.log`

    Verhalten bei Abweichungen:
      - Fehlende/veraltete Legacy-Mirrors werden atomar auf `anchor_state.json` nachgezogen.
      - Bei Epochen-Diskrepanz zwischen Bundle und Lockfile wird die höhere Epoche
        monoton übernommen und der Zustand **fail-closed** gehalten (ein versiegeltes
        `VACUUM`-Gate wird niemals still geöffnet; bei offenem `FLOW`-Gate und
        divergierender Epoche wird fail-closed auf `VACUUM` versiegelt).
      - Fehlt nach einem Prozessabbruch direkt nach dem Rename der zugehörige
        Audit-Eintrag, wird konsistent `COMMIT_RECONCILED`, `RECOVER_RECONCILED`
        bzw. `LOCK_RECONCILED` in `audit.log` nachgetragen.
    """
    with _anchor_mutex(base_dir):
        lock_path = base_dir / "heartbeat.lock"
        if not lock_path.exists():
            return {"reconciled": False, "actions": [], "reason": "no_lockfile"}

        bundle_path = base_dir / "anchor_state.json"
        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
        bundle = _load_state_bundle(base_dir)
        actions: list[str] = []

        bundle_epoch = int(bundle["epoch"])
        lock_epoch = int(lock_data["epoch"])
        bundle_head = str(bundle["state_hash"])
        is_sealed = bool(lock_data.get("is_sealed", False)) or lock_data.get("u_param") == -1

        # 1. Epochen- & Gate-Konsistenz (strikt monoton & fail-closed)
        eff_epoch = max(bundle_epoch, lock_epoch)
        if bundle_epoch != lock_epoch:
            if not is_sealed:
                # Unerwartete Epochen-Divergenz bei offenem Gate -> fail-closed versiegeln
                lock_data = {
                    "status": "VACUUM",
                    "code": "-1",
                    "u_param": -1,
                    "epoch": eff_epoch,
                    "is_sealed": True,
                    "reason": (
                        f"0 · 1 = -1 (Reconciliation Fail-Closed: Epochen-Divergenz "
                        f"bundle={bundle_epoch}, lock={lock_epoch})"
                    ),
                    "iso_time": _utc_now_iso(),
                }
                _atomic_write_json(lock_path, lock_data)
                actions.append(f"lock_sealed_epoch_mismatch:{eff_epoch}")
            else:
                # Recovery wurde zwischen Bundle-Write und Lock-Update unterbrochen ->
                # Epoche monoton anheben, aber VACUUM-Versiegelung zwingend erhalten!
                lock_data["epoch"] = eff_epoch
                _atomic_write_json(lock_path, lock_data)
                actions.append(f"lock_epoch_aligned_fail_closed:{eff_epoch}")

            if bundle_epoch != eff_epoch:
                bundle["epoch"] = eff_epoch
                if bundle_path.exists():
                    _atomic_write_json(bundle_path, bundle)
                actions.append(f"bundle_epoch_aligned:{eff_epoch}")

        # 2. Legacy-Mirrors nachziehen
        try:
            mirror_updates = _sync_legacy_mirrors(base_dir, bundle)
            for name in mirror_updates:
                actions.append(f"mirror_synced:{name}")
        except OSError:
            actions.append("mirror_sync_failed")

        # 3. Audit-Log gegen authoritatives Bundle & Lockfile abgleichen
        audit_path = base_dir / "audit.log"
        audit_entries = _read_audit_entries(audit_path)
        lock_status = str(lock_data.get("status", "UNKNOWN"))
        if audit_entries:
            last = audit_entries[-1]
            last_head = str(last.get("state_hash", ""))
            last_epoch = int(last.get("epoch", -1))
            last_status = str(last.get("status", ""))

            reconcile_event: str | None = None
            if last_head != bundle_head:
                reconcile_event = "COMMIT_RECONCILED"
            elif last_epoch < eff_epoch:
                reconcile_event = "RECOVER_RECONCILED"
            elif last_status != lock_status:
                reconcile_event = "LOCK_RECONCILED"

            if reconcile_event is not None:
                appended = _best_effort_audit_log(
                    audit_path,
                    event=reconcile_event,
                    status=lock_status,
                    state_hash=bundle_head,
                    epoch=eff_epoch,
                )
                if appended is not None:
                    actions.append(f"audit_appended:{reconcile_event}")
                else:
                    actions.append(f"audit_append_failed:{reconcile_event}")

        return {
            "reconciled": bool(actions),
            "actions": actions,
            "epoch": eff_epoch,
            "state_hash": bundle_head,
            "lock_status": lock_status,
            "is_sealed": bool(lock_data.get("is_sealed", False)),
        }


def _seal_vacuum(base_dir: Path, intent: str, reason: str, epoch: int, head_hash: str) -> dict:
    """
    Invariante I1 (Safety-Fence-First):
    Versiegelt heartbeat.lock ZUERST atomar auf VACUUM (-1),
    danach best-effort Forensik-Logging in minus.sink und audit.log.
    """
    sealed_lock = {
        "status": "VACUUM",
        "code": "-1",
        "u_param": -1,
        "epoch": epoch,
        "is_sealed": True,
        "reason": f"0 · 1 = -1 ({reason})",
        "iso_time": _utc_now_iso(),
    }
    _atomic_write_json(base_dir / "heartbeat.lock", sealed_lock)
    _best_effort_minus_sink(base_dir, intent, reason)
    _best_effort_audit_log(
        base_dir / "audit.log",
        event="VACUUM_LOCKED",
        status="VACUUM",
        state_hash=head_hash,
        epoch=epoch,
    )
    return sealed_lock


def init_anchor(base_dir: Path, ts: str = "2026-11-28T00:00:00Z") -> None:
    """Initialisiert den Brain-Anchor im Zustand DARK (u = 0, Epoche 1)."""
    with _anchor_mutex(base_dir):
        _atomic_write_json(
            base_dir / "anchor_state.json",
            {
                "state_hash": INITIAL_STATE_HASH,
                "epoch": 1,
                "processed_leaves": [],
            },
        )
        _atomic_write_text(base_dir / "state.hash", INITIAL_STATE_HASH + "\n")
        _atomic_write_json(base_dir / "processed_leaves.json", [])
        _atomic_write_json(
            base_dir / "heartbeat.lock",
            {
                "status": "DARK",
                "code": "0",
                "u_param": 0,
                "epoch": 1,
                "is_sealed": False,
                "reason": "Point Zero ist DUNKEL (Standby)",
                "iso_time": ts,
            },
        )
        (base_dir / "minus.sink").write_text("", encoding="utf-8")
        audit_path = base_dir / "audit.log"
        if audit_path.exists():
            audit_path.unlink()
        _best_effort_audit_log(
            audit_path,
            event="INIT_ANCHOR",
            status="DARK",
            state_hash=INITIAL_STATE_HASH,
            epoch=1,
            ts=ts,
        )


def activate_point_zero(
    base_dir: Path,
    sigma_0: str,
    verify_signature: Callable[[str, int], bool],
) -> dict:
    """Invariante I1: Schaltet heartbeat.lock via Signatur σ₀ von DARK auf FLOW (0*1)."""
    with _anchor_mutex(base_dir):
        reconcile_anchor_state(base_dir)
        lock_path = base_dir / "heartbeat.lock"
        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
        if lock_data.get("is_sealed"):
            raise PermissionError("Anker ist Vacuum Locked – Recovery in Epoche e + 1 nötig.")

        epoch = int(lock_data["epoch"])
        if not sigma_0 or not verify_signature(sigma_0, epoch):
            raise PermissionError("GATE: FAIL-CLOSED – Ungültige Point-Zero-Signatur (σ₀).")

        bundle = _load_state_bundle(base_dir)
        new_lock = {
            "status": "FLOW",
            "code": "0*1",
            "u_param": 1,
            "epoch": epoch,
            "is_sealed": False,
            "reason": "Point Zero ON-Button aktiviert (σ₀)",
            "iso_time": _utc_now_iso(),
        }
        _atomic_write_json(lock_path, new_lock)
        _best_effort_audit_log(
            base_dir / "audit.log",
            event="ACTIVATE_FLOW",
            status="FLOW",
            state_hash=bundle["state_hash"],
            epoch=epoch,
        )
        return new_lock


def _pre_flight_check_unlocked(
    base_dir: Path,
    intent: str,
    policy_ok: bool = True,
) -> tuple[str, str, dict, dict]:
    """Interne Pre-Flight-Prüfung innerhalb von _anchor_mutex."""
    reconcile_anchor_state(base_dir)
    lock_data = json.loads((base_dir / "heartbeat.lock").read_text(encoding="utf-8"))
    bundle = _load_state_bundle(base_dir)
    leaf_hash = _rfc6962_merkle_leaf(intent)
    head_hash = bundle["state_hash"]
    epoch = int(lock_data["epoch"])

    # 1. Fail-Closed bei DARK, VACUUM, Versiegelung oder Policy-Fault (Safety-Fence-First!)
    if (
        lock_data.get("is_sealed")
        or lock_data.get("u_param") != 1
        or lock_data.get("status") != "FLOW"
        or not policy_ok
    ):
        reason = (
            "Policy-Verletzung"
            if not policy_ok
            else f"Gate geschlossen (status={lock_data.get('status')}, u={lock_data.get('u_param')})"
        )
        _seal_vacuum(base_dir, intent, reason, epoch, head_hash)
        return "FAIL_CLOSED", leaf_hash, bundle, lock_data

    # 2. Invariante I3: Idempotenzprüfung auf atomarem State-Bundle
    if leaf_hash in bundle["processed_leaves"]:
        return "IDEMPOTENT_REPLAY", leaf_hash, bundle, lock_data

    return "ALLOW", leaf_hash, bundle, lock_data


def pre_flight_check(
    base_dir: Path,
    intent: str,
    policy_ok: bool = True,
) -> tuple[str, str]:
    """Öffentliche Pre-Flight-Prüfung (serialisiert über _anchor_mutex)."""
    with _anchor_mutex(base_dir):
        decision, leaf_hash, _, _ = _pre_flight_check_unlocked(
            base_dir, intent, policy_ok=policy_ok
        )
        return decision, leaf_hash


def prepare_transition(
    base_dir: Path,
    intent: str,
    policy_ok: bool = True,
) -> dict:
    """
    Explizite Phase 1 (2PC Prepare) für Tests mit unterbrochenem Ablauf:
    Bindet den Prepare-Token kryptografisch an (epoch, head_hash, leaf_hash).
    """
    with _anchor_mutex(base_dir):
        decision, leaf_hash, bundle, lock_data = _pre_flight_check_unlocked(
            base_dir, intent, policy_ok=policy_ok
        )
        if decision != "ALLOW":
            return {
                "outcome": decision,
                "state_hash": bundle["state_hash"],
                "leaf": leaf_hash,
                "epoch": int(lock_data["epoch"]),
            }
        new_head = _merkle_root_step(bundle["state_hash"], leaf_hash)
        return {
            "outcome": "PREPARED",
            "intent": intent,
            "leaf": leaf_hash,
            "prepared_epoch": int(lock_data["epoch"]),
            "expected_head": bundle["state_hash"],
            "new_head": new_head,
        }


def commit_prepared_transition(
    base_dir: Path,
    prepared: dict,
    simulate_commit_abort: bool = False,
    replace_fn: Callable[[Path, Path], None] = os.replace,
    dir_fsync_fn: Callable[[Path], bool] = _fsync_directory,
) -> dict:
    """
    Explizite Phase 2 (2PC Commit):
    Prüft unter _anchor_mutex, ob Gate noch FLOW, Epoche unverändert und
    Ground-State noch expected_head entspricht. Trennt Pre-Rename-Fehler
    (`ROLLBACK_R_DELTA`) strikt von unsicherer/erfolgreicher Post-Rename-Publikation
    (`POST_RENAME_RECONCILED` / `COMMIT_UNCERTAIN`).
    """
    if prepared.get("outcome") != "PREPARED":
        return prepared

    with _anchor_mutex(base_dir):
        reconcile_anchor_state(base_dir)
        lock_data = json.loads((base_dir / "heartbeat.lock").read_text(encoding="utf-8"))
        bundle = _load_state_bundle(base_dir)
        current_epoch = int(lock_data["epoch"])
        intent = prepared["intent"]
        leaf_hash = prepared["leaf"]

        # I3: Idempotenz-Prüfung erneut unter Lock (auch nach Post-Rename-Reconciliation)
        if leaf_hash in bundle["processed_leaves"]:
            return {
                "outcome": "IDEMPOTENT_REPLAY",
                "state_hash": bundle["state_hash"],
                "leaf": leaf_hash,
            }

        # I2 Boundary: Wurde zwischenzeitlich versiegelt oder Epoche gewechselt?
        if (
            lock_data.get("is_sealed")
            or lock_data.get("u_param") != 1
            or lock_data.get("status") != "FLOW"
            or current_epoch != int(prepared["prepared_epoch"])
            or bundle["state_hash"] != prepared["expected_head"]
        ):
            reason = (
                f"Stale Prepare / Gate-Änderung "
                f"(prepared_epoch={prepared['prepared_epoch']}, current_epoch={current_epoch}, "
                f"status={lock_data.get('status')})"
            )
            _best_effort_minus_sink(base_dir, intent, reason)
            _best_effort_audit_log(
                base_dir / "audit.log",
                event="STALE_PREPARE_ABORT",
                status=lock_data.get("status", "UNKNOWN"),
                state_hash=bundle["state_hash"],
                epoch=current_epoch,
            )
            return {
                "outcome": "STALE_PREPARE_ABORT",
                "state_hash": bundle["state_hash"],
                "leaf": leaf_hash,
            }

        if simulate_commit_abort:
            sink_record = _best_effort_minus_sink(
                base_dir, intent, "Rollback R(Δ): Abbruch zwischen Prepare und Commit"
            )
            _best_effort_audit_log(
                base_dir / "audit.log",
                event="ROLLBACK_R_DELTA",
                status="FLOW",
                state_hash=bundle["state_hash"],
                epoch=current_epoch,
            )
            return {
                "outcome": "ROLLBACK_R_DELTA",
                "state_hash": bundle["state_hash"],
                "sink_record": sink_record,
            }

        # I2 & I3: Einheitliches atomares Commit-Bundle (state_hash + processed_leaves in EINEM os.replace)
        new_bundle = {
            "state_hash": prepared["new_head"],
            "epoch": current_epoch,
            "processed_leaves": bundle["processed_leaves"] + [leaf_hash],
        }
        try:
            _atomic_write_json(
                base_dir / "anchor_state.json",
                new_bundle,
                replace_fn=replace_fn,
                dir_fsync_fn=dir_fsync_fn,
            )
        except (OSError, InterruptedError) as exc:
            # ZUERST authoritatives Bundle neu einlesen (Pre- vs. Post-Rename trennen!)
            # Reread failure is not proof of rollback. Require evidence
            # of either exact state before asserting the outcome.
            try:
                disk_bundle = _load_state_bundle(base_dir)
            except (OSError, json.JSONDecodeError) as read_exc:
                return {
                    "outcome": "COMMIT_UNCERTAIN",
                    "state_hash": None,
                    "last_confirmed_head": bundle["state_hash"],
                    "leaf": leaf_hash,
                    "error": str(exc),
                    "read_error": str(read_exc),
                }

            if disk_bundle != bundle and disk_bundle != new_bundle:
                return {
                    "outcome": "COMMIT_UNCERTAIN",
                    "state_hash": None,
                    "last_confirmed_head": bundle["state_hash"],
                    "leaf": leaf_hash,
                    "error": str(exc),
                }

            if disk_bundle == bundle:
                # Echter Pre-Rename-Abbruch -> R(Δ) Rollback, Grundzustand bleibt unberührt
                sink_record = _best_effort_minus_sink(
                    base_dir, intent, f"Rollback R(Δ): Commit-Rename fehlgeschlagen ({exc})"
                )
                _best_effort_audit_log(
                    base_dir / "audit.log",
                    event="ROLLBACK_R_DELTA",
                    status="FLOW",
                    state_hash=bundle["state_hash"],
                    epoch=current_epoch,
                )
                return {
                    "outcome": "ROLLBACK_R_DELTA",
                    "state_hash": bundle["state_hash"],
                    "sink_record": sink_record,
                    "error": str(exc),
                }

            # Post-Rename-Unterbrechung / Directory-fsync-Fehler:
            # KEIN falscher Rollback und KEIN Eintrag in minus.sink!
            mirrors_ok = True
            try:
                _sync_legacy_mirrors(base_dir, disk_bundle)
            except OSError:
                mirrors_ok = False

            audit_entry = _best_effort_audit_log(
                base_dir / "audit.log",
                event="COMMIT_2PC",
                status="FLOW",
                state_hash=prepared["new_head"],
                epoch=current_epoch,
            )
            outcome = (
                "POST_RENAME_RECONCILED"
                if (mirrors_ok and audit_entry is not None)
                else "COMMIT_UNCERTAIN"
            )
            return {
                "outcome": outcome,
                "state_hash": prepared["new_head"],
                "leaf": leaf_hash,
                "error": str(exc),
            }

        # Best-effort Spiegelung für Legacy-Inspektion
        try:
            _sync_legacy_mirrors(base_dir, new_bundle)
        except OSError:
            pass

        _best_effort_audit_log(
            base_dir / "audit.log",
            event="COMMIT_2PC",
            status="FLOW",
            state_hash=prepared["new_head"],
            epoch=current_epoch,
        )
        return {
            "outcome": "COMMITTED",
            "state_hash": prepared["new_head"],
            "leaf": leaf_hash,
        }


def execute_transition(
    base_dir: Path,
    intent: str,
    policy_ok: bool = True,
    simulate_commit_abort: bool = False,
    replace_fn: Callable[[Path, Path], None] = os.replace,
    dir_fsync_fn: Callable[[Path], bool] = _fsync_directory,
) -> dict:
    """Führt Prepare und Commit atomar serialisiert unter _anchor_mutex aus (I1–I4)."""
    with _anchor_mutex(base_dir):
        prepared = prepare_transition(base_dir, intent, policy_ok=policy_ok)
        if prepared.get("outcome") != "PREPARED":
            return prepared
        return commit_prepared_transition(
            base_dir,
            prepared,
            simulate_commit_abort=simulate_commit_abort,
            replace_fn=replace_fn,
            dir_fsync_fn=dir_fsync_fn,
        )


def recover_from_point_zero(
    base_dir: Path,
    sigma_0: str,
    verify_signature: Callable[[str, int], bool],
) -> dict:
    """
    Hebt 'Vacuum Locked' (u = -1, is_sealed = True) in Epoche e + 1 auf
    und schaltet bei gültiger menschlicher Signatur (σ₀) direkt in FLOW (0*1, u = 1).
    """
    with _anchor_mutex(base_dir):
        reconcile_anchor_state(base_dir)
        lock_path = base_dir / "heartbeat.lock"
        if not lock_path.exists():
            raise FileNotFoundError(f"Lockfile nicht gefunden: {lock_path}")

        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
        if lock_data.get("u_param") != -1 or not lock_data.get("is_sealed", False):
            raise RuntimeError(
                f"Recovery nicht nötig/zulässig: Status ist {lock_data.get('status')} "
                f"(u_param={lock_data.get('u_param')}, is_sealed={lock_data.get('is_sealed')})."
            )

        current_epoch = int(lock_data["epoch"])
        next_epoch = current_epoch + 1

        if not sigma_0 or not verify_signature(sigma_0, next_epoch):
            raise PermissionError(
                "GATE: FAIL-CLOSED – Ungültige oder fehlende Point-Zero-Signatur (σ₀). "
                "Anker bleibt in Vacuum Locked (u = -1)."
            )

        bundle = _load_state_bundle(base_dir)
        bundle["epoch"] = next_epoch
        _atomic_write_json(base_dir / "anchor_state.json", bundle)

        now_iso = _utc_now_iso()
        new_lock_data = {
            "status": "FLOW",
            "code": "0*1",
            "u_param": 1,
            "epoch": next_epoch,
            "is_sealed": False,
            "reason": f"Point Zero Recovery-Freigabe (σ₀) in Epoche {next_epoch}",
            "iso_time": now_iso,
        }
        _atomic_write_json(lock_path, new_lock_data)

        _best_effort_audit_log(
            base_dir / "audit.log",
            event="RECOVER_EPOCH",
            status="FLOW",
            state_hash=bundle["state_hash"],
            epoch=next_epoch,
            ts=now_iso,
        )
        return new_lock_data


def verify_audit_chain(audit_log_path: Path, base_dir: Path | None = None) -> int:
    """
    Verifiziert die gesamte SHA-256-prev_hash-Kette in `audit.log`.
    Wird optional `base_dir` übergeben, wird zusätzlich die Übereinstimmung
    des letzten Eintrags (`state_hash`, `epoch`) mit dem authoritativen
    `anchor_state.json` erzwungen.
    """
    lines = [
        line.strip()
        for line in audit_log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    expected_prev = GENESIS_PREV_HASH
    last_entry: dict | None = None
    for idx, line in enumerate(lines, start=1):
        entry = json.loads(line)
        assert entry["seq"] == idx, f"Sequenzfehler bei {idx}"
        assert entry["prev_hash"] == expected_prev, f"prev_hash-Fehler bei {idx}"
        expected_prev = hashlib.sha256(line.encode("utf-8")).hexdigest()
        last_entry = entry

    if base_dir is not None:
        assert last_entry is not None, "audit.log ist leer"
        bundle = _load_state_bundle(base_dir)
        assert last_entry["state_hash"] == bundle["state_hash"], (
            f"Audit-state_hash ({last_entry['state_hash']}) != "
            f"anchor_state.json ({bundle['state_hash']})"
        )
        assert int(last_entry["epoch"]) == int(bundle["epoch"]), (
            f"Audit-epoch ({last_entry['epoch']}) != "
            f"anchor_state.json ({bundle['epoch']})"
        )
    return len(lines)


def verify_anchor_consistency(base_dir: Path) -> dict:
    """
    Prüft vollständig, ob `audit.log` (Kette + letzter Eintrag), `heartbeat.lock`,
    `state.hash` und `processed_leaves.json` exakt mit dem authoritativen
    `anchor_state.json` übereinstimmen.
    """
    with _anchor_mutex(base_dir):
        audit_path = base_dir / "audit.log"
        audit_count = verify_audit_chain(audit_path, base_dir=base_dir)
        audit_entries = _read_audit_entries(audit_path)
        last_audit = audit_entries[-1]

        bundle = _load_state_bundle(base_dir)
        lock_data = json.loads((base_dir / "heartbeat.lock").read_text(encoding="utf-8"))

        assert int(lock_data["epoch"]) == int(bundle["epoch"]), (
            f"Lock-epoch ({lock_data['epoch']}) != bundle-epoch ({bundle['epoch']})"
        )
        assert last_audit["status"] == lock_data["status"], (
            f"Audit-status ({last_audit['status']}) != lock-status ({lock_data['status']})"
        )

        mirror_head = (base_dir / "state.hash").read_text(encoding="utf-8").strip()
        assert mirror_head == bundle["state_hash"], (
            f"state.hash ({mirror_head}) != anchor_state.json ({bundle['state_hash']})"
        )
        mirror_leaves = json.loads((base_dir / "processed_leaves.json").read_text(encoding="utf-8"))
        assert mirror_leaves == bundle["processed_leaves"], (
            "processed_leaves.json != anchor_state.json['processed_leaves']"
        )

        return {
            "ok": True,
            "audit_entries": audit_count,
            "state_hash": bundle["state_hash"],
            "epoch": int(bundle["epoch"]),
            "lock_status": lock_data["status"],
            "is_sealed": bool(lock_data.get("is_sealed", False)),
        }


# ==============================================================================
# 11/11-PoC-Suite (4 Basis-Tests + 7 gehärtete Boundary-Tests)
# ==============================================================================

def _demo_verifier(sigma: str, epoch: int) -> bool:
    return sigma == f"SIG_POINT_ZERO_EPOCH_{epoch}"


def test_1_flow_and_i3_replay() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        init_anchor(base)
        activate_point_zero(base, "SIG_POINT_ZERO_EPOCH_1", _demo_verifier)

        res1 = execute_transition(base, "UPDATE_POLICY_ANCHOR::EPOCH_SYNC_V1")
        assert res1["outcome"] == "COMMITTED"
        assert res1["state_hash"] != INITIAL_STATE_HASH

        res2 = execute_transition(base, "UPDATE_POLICY_ANCHOR::EPOCH_SYNC_V1")
        assert res2["outcome"] == "IDEMPOTENT_REPLAY"
        assert res2["state_hash"] == res1["state_hash"]
        verify_anchor_consistency(base)
    print("Test 1 (FLOW & I3-Replay): PASS")


def test_2_vacuum_fail_closed() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        init_anchor(base)

        res = execute_transition(base, "UNAUTHORIZED_AGENT_IMPULSE")
        assert res["outcome"] == "FAIL_CLOSED"
        assert _load_state_bundle(base)["state_hash"] == INITIAL_STATE_HASH

        lock = json.loads((base / "heartbeat.lock").read_text(encoding="utf-8"))
        assert lock["status"] == "VACUUM"
        assert lock["u_param"] == -1
        assert lock["is_sealed"] is True

        sink_lines = (base / "minus.sink").read_text(encoding="utf-8").strip().splitlines()
        assert len(sink_lines) == 1
        assert json.loads(sink_lines[0])["record"].startswith(f"-1::{HARDWARE_ID}::")
        verify_anchor_consistency(base)
    print("Test 2 (VACUUM -1 / Fail-Closed): PASS")


def test_3_rollback_r_delta() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        init_anchor(base)
        activate_point_zero(base, "SIG_POINT_ZERO_EPOCH_1", _demo_verifier)

        res = execute_transition(
            base,
            "LGWS_INFRA_ALLOCATION::2PC_TEST",
            simulate_commit_abort=True,
        )
        assert res["outcome"] == "ROLLBACK_R_DELTA"
        assert _load_state_bundle(base)["state_hash"] == INITIAL_STATE_HASH
        verify_anchor_consistency(base)
    print("Test 3 (Rollback R(Δ)): PASS")


def test_4_recovery_epoch_plus_one() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        init_anchor(base)
        execute_transition(base, "TRIGGER_VACUUM")

        try:
            recover_from_point_zero(base, "WRONG_SIG", _demo_verifier)
            raise AssertionError("Ungültige Signatur hätte abgelehnt werden müssen.")
        except PermissionError:
            pass

        recovered = recover_from_point_zero(base, "SIG_POINT_ZERO_EPOCH_2", _demo_verifier)
        assert recovered["status"] == "FLOW"
        assert recovered["epoch"] == 2
        assert recovered["is_sealed"] is False

        res = execute_transition(base, "POST_RECOVERY_COMMIT")
        assert res["outcome"] == "COMMITTED"
        verify_anchor_consistency(base)
    print("Test 4 (Recovery e + 1): PASS")


def test_5_i1_seal_independent_of_forensic_sink() -> None:
    """I1 Boundary: Selbst wenn minus.sink nicht schreibbar ist, wird das Gate versiegelt."""
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        init_anchor(base)
        activate_point_zero(base, "SIG_POINT_ZERO_EPOCH_1", _demo_verifier)

        # minus.sink durch ein Verzeichnis ersetzen -> open(..., 'a') wirft IsADirectoryError (OSError)
        (base / "minus.sink").unlink()
        (base / "minus.sink").mkdir()

        res = execute_transition(base, "POLICY_FAULT_UNWRITABLE_SINK", policy_ok=False)
        assert res["outcome"] == "FAIL_CLOSED"

        lock = json.loads((base / "heartbeat.lock").read_text(encoding="utf-8"))
        assert lock["status"] == "VACUUM"
        assert lock["u_param"] == -1
        assert lock["is_sealed"] is True

        # Nachfolgender Übergang wird sauber blockiert
        res2 = execute_transition(base, "SUBSEQUENT_ATTEMPT")
        assert res2["outcome"] == "FAIL_CLOSED"
        assert _load_state_bundle(base)["state_hash"] == INITIAL_STATE_HASH
    print("Test 5 (I1 Boundary - Safety-Fence-First): PASS")


def test_6_i2_stale_prepare_across_seal_and_epoch() -> None:
    """I2 Boundary: Ein Prepare aus Epoche 1 darf nach Seal & Recovery in Epoche 2 nicht committen."""
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        init_anchor(base)
        activate_point_zero(base, "SIG_POINT_ZERO_EPOCH_1", _demo_verifier)

        prep = prepare_transition(base, "EPOCH_1_PENDING_INTENT")
        assert prep["outcome"] == "PREPARED"

        # Zwischen Prepare und Commit: Policy-Fault -> Seal -> Recovery in Epoche 2
        res_fault = execute_transition(base, "INTERVENING_FAULT", policy_ok=False)
        assert res_fault["outcome"] == "FAIL_CLOSED"
        recover_from_point_zero(base, "SIG_POINT_ZERO_EPOCH_2", _demo_verifier)

        # Versuch, den alten Epoche-1-Prepare zu committen -> muss abgewiesen werden
        res_stale = commit_prepared_transition(base, prep)
        assert res_stale["outcome"] == "STALE_PREPARE_ABORT"
        assert _load_state_bundle(base)["state_hash"] == INITIAL_STATE_HASH
        verify_anchor_consistency(base)
    print("Test 6 (I2 Boundary - Stale-Epoch-Abort): PASS")


def test_7_i3_concurrent_overlap_commits_once() -> None:
    """I3 Boundary: Zwei parallele identische Requests committen genau einmal."""
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        init_anchor(base)
        activate_point_zero(base, "SIG_POINT_ZERO_EPOCH_1", _demo_verifier)

        results: list[dict] = []
        barrier = threading.Barrier(2)

        def worker() -> None:
            barrier.wait()
            results.append(execute_transition(base, "CONCURRENT_INTENT::SAME_LEAF"))

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        outcomes = sorted(r["outcome"] for r in results)
        assert outcomes == ["COMMITTED", "IDEMPOTENT_REPLAY"], f"Unerwartet: {outcomes}"
        assert len(_load_state_bundle(base)["processed_leaves"]) == 1
        verify_anchor_consistency(base)
    print("Test 7 (I3 Boundary - Concurrent Overlap): PASS")


def test_8_i4_rename_failure_cleanup() -> None:
    """I4 Boundary: Ein os.replace()-Fehler räumt .tmp auf, loggt Rollback und lässt State intakt."""
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        init_anchor(base)
        activate_point_zero(base, "SIG_POINT_ZERO_EPOCH_1", _demo_verifier)

        def failing_replace(_src: Path, _dst: Path) -> None:
            raise OSError("Simulierter Rename-Fehler")

        res = execute_transition(base, "RENAME_FAIL_INTENT", replace_fn=failing_replace)
        assert res["outcome"] == "ROLLBACK_R_DELTA"
        assert _load_state_bundle(base)["state_hash"] == INITIAL_STATE_HASH
        assert not (base / "anchor_state.json.tmp").exists()

        sink_lines = (base / "minus.sink").read_text(encoding="utf-8").strip().splitlines()
        assert len(sink_lines) == 1
        verify_anchor_consistency(base)
    print("Test 8 (I4 Boundary - Rename-Failure Cleanup): PASS")


def test_9_post_rename_error_no_false_rollback() -> None:
    """Post-Rename Boundary: Fehler/InterruptedError nach os.replace darf keinen falschen Rollback buchen."""
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        init_anchor(base)
        activate_point_zero(base, "SIG_POINT_ZERO_EPOCH_1", _demo_verifier)

        def failing_dir_fsync(_dir_path: Path) -> bool:
            raise OSError("Simulierter Directory-fsync-Fehler nach Rename")

        res = execute_transition(
            base,
            "POST_RENAME_FSYNC_FAIL",
            dir_fsync_fn=failing_dir_fsync,
        )
        assert res["outcome"] == "POST_RENAME_RECONCILED", f"Unerwartet: {res}"
        assert res["state_hash"] != INITIAL_STATE_HASH

        # Kein falscher Rollback-Eintrag in minus.sink!
        assert (base / "minus.sink").read_text(encoding="utf-8").strip() == ""

        # Audit-Log, Bundle und Legacy-Mirrors sind exakt konsistent
        verify_anchor_consistency(base)

        # Retry liefert IDEMPOTENT_REPLAY (kein Doppel-Commit)
        retry = execute_transition(base, "POST_RENAME_FSYNC_FAIL")
        assert retry["outcome"] == "IDEMPOTENT_REPLAY"
        assert retry["state_hash"] == res["state_hash"]

        # Ebenso für InterruptedError direkt nach erfolgreichem Rename
        def interrupt_after_rename(src: Path, dst: Path) -> None:
            os.replace(src, dst)
            raise InterruptedError("Simulierte Unterbrechung direkt nach Rename")

        res2 = execute_transition(
            base,
            "POST_RENAME_INTERRUPT",
            replace_fn=interrupt_after_rename,
        )
        assert res2["outcome"] == "POST_RENAME_RECONCILED", f"Unerwartet: {res2}"
        assert (base / "minus.sink").read_text(encoding="utf-8").strip() == ""
        verify_anchor_consistency(base)
    print("Test 9 (Post-Rename Boundary - Kein falscher Rollback): PASS")


def test_10_child_process_crash_after_rename_reconciles() -> None:
    """Crash-Reconciliation Boundary: Echter Child-Process-Exit (os._exit) direkt nach Rename von anchor_state.json."""
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        init_anchor(base)
        activate_point_zero(base, "SIG_POINT_ZERO_EPOCH_1", _demo_verifier)

        script_path = Path(__file__).resolve()
        child_code = (
            "import os, sys\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(script_path.parent)!r})\n"
            f"import {script_path.stem} as ba\n"
            "def crash_after_rename(src, dst):\n"
            "    os.replace(src, dst)\n"
            "    os._exit(99)\n"
            f"ba.execute_transition(Path({str(base)!r}), 'CHILD_CRASH_INTENT', replace_fn=crash_after_rename)\n"
        )
        proc = subprocess.run([sys.executable, "-c", child_code], capture_output=True, text=True)
        assert proc.returncode == 99, f"Erwartet Exit-Code 99, erhalten {proc.returncode}: {proc.stderr}"

        # Unmittelbar nach dem Crash ist audit.log noch inkonsistent zum neuen anchor_state.json!
        try:
            verify_anchor_consistency(base)
            raise AssertionError("verify_anchor_consistency hätte vor Reconciliation fehlschlagen müssen.")
        except AssertionError as exc:
            assert "Audit-state_hash" in str(exc), f"Unerwartete Meldung: {exc}"

        # Reopen + deterministische Reconciliation stellt alles wieder her
        rec = reconcile_anchor_state(base)
        assert rec["reconciled"] is True
        assert "audit_appended:COMMIT_RECONCILED" in rec["actions"], rec
        assert "mirror_synced:state.hash" in rec["actions"], rec
        assert "mirror_synced:processed_leaves.json" in rec["actions"], rec

        consistency = verify_anchor_consistency(base)
        assert consistency["ok"] is True

        # Retry committet nicht doppelt
        retry = execute_transition(base, "CHILD_CRASH_INTENT")
        assert retry["outcome"] == "IDEMPOTENT_REPLAY"
        assert len(_load_state_bundle(base)["processed_leaves"]) == 1
    print("Test 10 (Crash-Reconciliation Boundary - Child-Process Exit): PASS")


def test_11_recovery_boundary_interrupted_publication() -> None:
    """Recovery-Grenze Boundary: Unterbrochenes recover_from_point_zero zwischen Bundle, Lockfile und Audit-Log."""
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        init_anchor(base)
        # In VACUUM (Epoche 1, versiegelt) versetzen
        res = execute_transition(base, "FORCE_VACUUM_PRE_RECOVERY")
        assert res["outcome"] == "FAIL_CLOSED"

        # Simuliere Abbruch direkt nachdem recover_from_point_zero anchor_state.json auf Epoche 2
        # angehoben hat, bevor heartbeat.lock und audit.log aktualisiert wurden:
        bundle = _load_state_bundle(base)
        bundle["epoch"] = 2
        _atomic_write_json(base / "anchor_state.json", bundle)

        # Vor Reconciliation ist Konsistenzprüfung rot
        try:
            verify_anchor_consistency(base)
            raise AssertionError("Inkonsistenz hätte vor Reconciliation erkannt werden müssen.")
        except AssertionError:
            pass

        # Reconciliation muss Epoche angleichen, Audit-Log (RECOVER_RECONCILED) ergänzen
        # und das Gate STRIKT FAIL-CLOSED (VACUUM, is_sealed=True) lassen!
        rec = reconcile_anchor_state(base)
        assert rec["reconciled"] is True
        assert rec["epoch"] == 2
        assert rec["is_sealed"] is True
        assert rec["lock_status"] == "VACUUM"
        assert "lock_epoch_aligned_fail_closed:2" in rec["actions"], rec
        assert "audit_appended:RECOVER_RECONCILED" in rec["actions"], rec

        consistency = verify_anchor_consistency(base)
        assert consistency["ok"] is True
        assert consistency["epoch"] == 2
        assert consistency["is_sealed"] is True

        # Nachfolgender Versuch ohne frisches Recovery in Epoche 3 bleibt fail-closed!
        blocked = execute_transition(base, "SHOULD_STAY_BLOCKED")
        assert blocked["outcome"] == "FAIL_CLOSED"

        # Sauberes Recovery in Epoche 3 (e + 1) öffnet FLOW
        recovered = recover_from_point_zero(base, "SIG_POINT_ZERO_EPOCH_3", _demo_verifier)
        assert recovered["status"] == "FLOW"
        assert recovered["epoch"] == 3
        assert recovered["is_sealed"] is False

        ok_commit = execute_transition(base, "POST_RECONCILED_RECOVERY_COMMIT")
        assert ok_commit["outcome"] == "COMMITTED"
        verify_anchor_consistency(base)
    print("Test 11 (Recovery-Grenze Boundary - Fail-Closed Reconciliation): PASS")


if __name__ == "__main__":
    test_1_flow_and_i3_replay()
    test_2_vacuum_fail_closed()
    test_3_rollback_r_delta()
    test_4_recovery_epoch_plus_one()
    test_5_i1_seal_independent_of_forensic_sink()
    test_6_i2_stale_prepare_across_seal_and_epoch()
    test_7_i3_concurrent_overlap_commits_once()
    test_8_i4_rename_failure_cleanup()
    test_9_post_rename_error_no_false_rollback()
    test_10_child_process_crash_after_rename_reconciles()
    test_11_recovery_boundary_interrupted_publication()
    print("\n11/11-PoC-Suite (Hardened v2): ALL PASS")
