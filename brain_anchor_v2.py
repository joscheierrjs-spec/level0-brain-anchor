#!/usr/bin/env python3
"""
Level 0 Brain-Anchor PoC v2 (Hardened Reference Revision)
=========================================================
Demonstrator für deterministische Agenten-Governance am Point Zero:
- Invariante I1: Authorization / Chain of Intent (σ₀) & Safety-Fence-First
- Invariante I2: Atomicity & Isolation (Serialisierter Lock + einheitliches State-Bundle + Epochen-Check)
- Invariante I3: Idempotence (Atomares State+Leaf-Bundle verhindert Doppel-Commit bei Retry/Overlap)
- Invariante I4: Recovery Closure & Minus-Sink (R(Δ) inkl. Rename-Error-Cleanup, 0 · 1 = -1)
- Recovery in Epoche e + 1 via recover_from_point_zero() direkt in FLOW (0*1)

Hinweis zur Namensgebung:
Die Zustandsmatrix (DARK u=0, FLOW u=1, VACUUM u=-1) wurde in früheren Projektdokumenten
intern als "RFC 9882" referenziert. Dies ist eine reine Projektbezeichnung und nicht
identisch mit dem offiziellen IETF-Standard RFC 9882 (ML-DSA in CMS).

Scope-Hinweis:
Dieser PoC nutzt OS-File-Locking (fcntl.flock) und atomares os.replace() zur
Demonstration der Invarianten auf einem lokalen Host. Für Produktivsysteme mit
unvertrauenswürdigem Host-OS ist Hardware-Fencing (TEE / HSM) erforderlich.

8/8-Test-Suite (4 Basis-Tests + 4 gehärtete Boundary-Tests nach M-Review):
1) FLOW & I3-Replay
2) VACUUM (-1) / Fail-Closed
3) Rollback R(Δ)
4) Recovery e + 1
5) I1 Boundary: Safety-Fence-First (Seal greift auch bei nicht-schreibbarem minus.sink)
6) I2 Boundary: Stale-Epoch / Mid-Flight-Seal stoppt ausstehenden Prepare-Commit
7) I3 Boundary: Überlappende/parallele identische Requests committen maximal einmal
8) I4 Boundary: Rename-Fehler (os.replace) räumt .tmp auf und lässt Grundzustand intakt
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator

HARDWARE_ID = "HW-a1d5491b0115"
INITIAL_STATE_HASH = "df47d79dbc88351d4443f77c13bb9e1183c4c7953b2da959207f7e59644b4d55"
GENESIS_PREV_HASH = "0" * 64

_PROCESS_LOCK = threading.RLock()
_LOCK_DEPTH = threading.local()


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
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            _LOCK_DEPTH.depth = 1
            try:
                yield
            finally:
                _LOCK_DEPTH.depth = 0
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def _atomic_write_text(
    target_path: Path,
    content: str,
    replace_fn: Callable[[Path, Path], None] = os.replace,
) -> None:
    """Invariante I2: Vorbereitung über eindeutige .tmp mit fsync, danach atomar replace_fn."""
    tmp_path = target_path.with_suffix(target_path.suffix + ".tmp")
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        replace_fn(tmp_path, target_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _atomic_write_json(
    target_path: Path,
    payload: dict | list,
    replace_fn: Callable[[Path, Path], None] = os.replace,
) -> None:
    _atomic_write_text(
        target_path,
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        replace_fn=replace_fn,
    )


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
) -> dict:
    """
    Explizite Phase 2 (2PC Commit):
    Prüft unter _anchor_mutex, ob Gate noch FLOW, Epoche unverändert und
    Ground-State noch expected_head entspricht. Verhindert Stale-Epoch-Commits (I2).
    """
    if prepared.get("outcome") != "PREPARED":
        return prepared

    with _anchor_mutex(base_dir):
        lock_data = json.loads((base_dir / "heartbeat.lock").read_text(encoding="utf-8"))
        bundle = _load_state_bundle(base_dir)
        current_epoch = int(lock_data["epoch"])
        intent = prepared["intent"]
        leaf_hash = prepared["leaf"]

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

        # I3: Idempotenz-Prüfung erneut unter Lock
        if leaf_hash in bundle["processed_leaves"]:
            return {
                "outcome": "IDEMPOTENT_REPLAY",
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
            )
        except OSError as exc:
            # I4: Rename-/Commit-Fehler -> R(Δ) Rollback, Grundzustand bleibt unberührt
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

        # Best-effort Spiegelung für Legacy-Inspektion
        try:
            _atomic_write_text(base_dir / "state.hash", prepared["new_head"] + "\n")
            _atomic_write_json(
                base_dir / "processed_leaves.json", new_bundle["processed_leaves"]
            )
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


def verify_audit_chain(audit_log_path: Path) -> int:
    """Verifiziert die gesamte SHA-256-prev_hash-Kette in audit.log."""
    lines = [
        line.strip()
        for line in audit_log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    expected_prev = GENESIS_PREV_HASH
    for idx, line in enumerate(lines, start=1):
        entry = json.loads(line)
        assert entry["seq"] == idx, f"Sequenzfehler bei {idx}"
        assert entry["prev_hash"] == expected_prev, f"prev_hash-Fehler bei {idx}"
        expected_prev = hashlib.sha256(line.encode("utf-8")).hexdigest()
    return len(lines)


# ==============================================================================
# 8/8-PoC-Suite (4 Basis-Tests + 4 gehärtete Boundary-Tests)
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
        verify_audit_chain(base / "audit.log")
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
        verify_audit_chain(base / "audit.log")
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
        verify_audit_chain(base / "audit.log")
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
        verify_audit_chain(base / "audit.log")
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
        verify_audit_chain(base / "audit.log")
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
        verify_audit_chain(base / "audit.log")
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
        verify_audit_chain(base / "audit.log")
    print("Test 8 (I4 Boundary - Rename-Failure Cleanup): PASS")


if __name__ == "__main__":
    test_1_flow_and_i3_replay()
    test_2_vacuum_fail_closed()
    test_3_rollback_r_delta()
    test_4_recovery_epoch_plus_one()
    test_5_i1_seal_independent_of_forensic_sink()
    test_6_i2_stale_prepare_across_seal_and_epoch()
    test_7_i3_concurrent_overlap_commits_once()
    test_8_i4_rename_failure_cleanup()
    print("\n8/8-PoC-Suite (Hardened v2): ALL PASS")
