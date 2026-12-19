#!/usr/bin/env python3
"""
Level 0 Brain-Anchor PoC (RFC 9882)
===================================
Demonstrator für deterministische Agenten-Governance am Point Zero:
- Invariante I1: Authorization / Chain of Intent (σ₀)
- Invariante I2: Atomicity & Isolation (2PC: state.tmp + fsync + os.replace, RFC-6962-Merkle-Leaf)
- Invariante I3: Idempotence (IDEMPOTENT_REPLAY)
- Invariante I4: Recovery Closure & Minus-Sink (R(Δ), 0 · 1 = -1, -1::HW-a1d5491b0115::<intent[:16]>)
- Recovery in Epoche e + 1 via recover_from_point_zero() direkt in FLOW (0*1)

4/4-PoC-Suite:
1) FLOW & I3-Replay
2) VACUUM (-1) / Fail-Closed
3) Rollback R(Δ)
4) Recovery e + 1
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

HARDWARE_ID = "HW-a1d5491b0115"
INITIAL_STATE_HASH = "df47d79dbc88351d4443f77c13bb9e1183c4c7953b2da959207f7e59644b4d55"
GENESIS_PREV_HASH = "0" * 64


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


def _atomic_write_text(target_path: Path, content: str) -> None:
    """Invariante I2: Vorbereitung über .tmp mit fsync, danach atomar os.replace."""
    tmp_path = target_path.with_suffix(target_path.suffix + ".tmp")
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, target_path)


def _atomic_write_json(target_path: Path, payload: dict) -> None:
    _atomic_write_text(
        target_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    )


def _append_audit_log(
    audit_log_path: Path,
    event: str,
    status: str,
    state_hash: str,
    epoch: int,
    ts: str | None = None,
) -> dict:
    """Schreibt die lückenlose SHA-256-Hash-Kette in audit.log fort."""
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


def _append_minus_sink(base_dir: Path, intent: str, reason: str) -> str:
    """Invariante I4: Hardware-attribuierte Absorption in minus.sink (-1)."""
    record = f"-1::{HARDWARE_ID}::{intent[:16]}"
    entry = {
        "record": record,
        "hardware_id": HARDWARE_ID,
        "intent": intent,
        "reason": reason,
        "ts": _utc_now_iso(),
    }
    sink_path = base_dir / "minus.sink"
    with open(sink_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
    return record


def init_anchor(base_dir: Path, ts: str = "2026-11-28T00:00:00Z") -> None:
    """Initialisiert den Brain-Anchor im Zustand DARK (u = 0, Epoche 1)."""
    base_dir.mkdir(parents=True, exist_ok=True)
    _atomic_write_text(base_dir / "state.hash", INITIAL_STATE_HASH + "\n")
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
    (base_dir / "processed_leaves.json").write_text("[]\n", encoding="utf-8")
    audit_path = base_dir / "audit.log"
    if audit_path.exists():
        audit_path.unlink()
    _append_audit_log(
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
    lock_path = base_dir / "heartbeat.lock"
    lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
    if lock_data.get("is_sealed"):
        raise PermissionError("Anker ist Vacuum Locked – Recovery in Epoche e + 1 nötig.")

    epoch = int(lock_data["epoch"])
    if not sigma_0 or not verify_signature(sigma_0, epoch):
        raise PermissionError("GATE: FAIL-CLOSED – Ungültige Point-Zero-Signatur (σ₀).")

    head_hash = (base_dir / "state.hash").read_text(encoding="utf-8").strip()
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
    _append_audit_log(
        base_dir / "audit.log",
        event="ACTIVATE_FLOW",
        status="FLOW",
        state_hash=head_hash,
        epoch=epoch,
    )
    return new_lock


def pre_flight_check(
    base_dir: Path,
    intent: str,
    policy_ok: bool = True,
) -> tuple[str, str]:
    """
    Prüft Lockfile, Policy und Idempotenz (I1, I3, I4) vor jedem Commit.
    Rückgabe: (decision, leaf_hash) mit decision in {'ALLOW', 'IDEMPOTENT_REPLAY', 'FAIL_CLOSED'}.
    """
    lock_path = base_dir / "heartbeat.lock"
    lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
    leaf_hash = _rfc6962_merkle_leaf(intent)

    # 1. Fail-Closed bei DARK (u=0), VACUUM/HALT (u=-1), Versiegelung oder Policy-Fault
    if (
        lock_data.get("is_sealed")
        or lock_data.get("u_param") != 1
        or lock_data.get("status") != "FLOW"
        or not policy_ok
    ):
        reason = (
            "RFC 9882 Fault: Policy-Verletzung"
            if not policy_ok
            else f"Gate geschlossen (status={lock_data.get('status')}, u={lock_data.get('u_param')})"
        )
        _append_minus_sink(base_dir, intent, reason)
        epoch = int(lock_data["epoch"])
        head_hash = (base_dir / "state.hash").read_text(encoding="utf-8").strip()
        sealed_lock = {
            "status": "VACUUM",
            "code": "-1",
            "u_param": -1,
            "epoch": epoch,
            "is_sealed": True,
            "reason": f"0 · 1 = -1 ({reason})",
            "iso_time": _utc_now_iso(),
        }
        _atomic_write_json(lock_path, sealed_lock)
        _append_audit_log(
            base_dir / "audit.log",
            event="VACUUM_LOCKED",
            status="VACUUM",
            state_hash=head_hash,
            epoch=epoch,
        )
        return "FAIL_CLOSED", leaf_hash

    # 2. Invariante I3: Idempotenzprüfung (Replay-Schutz)
    processed_path = base_dir / "processed_leaves.json"
    processed = json.loads(processed_path.read_text(encoding="utf-8"))
    if leaf_hash in processed:
        return "IDEMPOTENT_REPLAY", leaf_hash

    return "ALLOW", leaf_hash


def execute_transition(
    base_dir: Path,
    intent: str,
    policy_ok: bool = True,
    simulate_commit_abort: bool = False,
) -> dict:
    """
    Führt einen vollständigen Zwei-Phasen-Zustandsübergang aus (I1–I4).
    """
    decision, leaf_hash = pre_flight_check(base_dir, intent, policy_ok=policy_ok)
    state_path = base_dir / "state.hash"
    lock_path = base_dir / "heartbeat.lock"
    head_hash = state_path.read_text(encoding="utf-8").strip()
    lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
    epoch = int(lock_data["epoch"])

    if decision == "FAIL_CLOSED":
        return {"outcome": "FAIL_CLOSED", "state_hash": head_hash, "leaf": leaf_hash}

    if decision == "IDEMPOTENT_REPLAY":
        return {"outcome": "IDEMPOTENT_REPLAY", "state_hash": head_hash, "leaf": leaf_hash}

    # Phase 1 (2PC Prepare): state.tmp mit fsync vorbereiten
    new_head = _merkle_root_step(head_hash, leaf_hash)
    tmp_state_path = state_path.with_suffix(".hash.tmp")
    with open(tmp_state_path, "w", encoding="utf-8") as f:
        f.write(new_head + "\n")
        f.flush()
        os.fsync(f.fileno())

    # Simulierter Abbruch zwischen Prepare und Commit -> Rollback R(Δ) (Invariante I4)
    if simulate_commit_abort:
        if tmp_state_path.exists():
            tmp_state_path.unlink()
        sink_record = _append_minus_sink(
            base_dir, intent, "Rollback R(Δ): Abbruch zwischen Prepare und Commit"
        )
        _append_audit_log(
            base_dir / "audit.log",
            event="ROLLBACK_R_DELTA",
            status="FLOW",
            state_hash=head_hash,
            epoch=epoch,
        )
        return {
            "outcome": "ROLLBACK_R_DELTA",
            "state_hash": head_hash,
            "sink_record": sink_record,
        }

    # Phase 2 (2PC Commit): Atomare Festschreibung via os.replace (Invariante I2)
    os.replace(tmp_state_path, state_path)

    processed_path = base_dir / "processed_leaves.json"
    processed = json.loads(processed_path.read_text(encoding="utf-8"))
    processed.append(leaf_hash)
    _atomic_write_json(processed_path, processed)

    _append_audit_log(
        base_dir / "audit.log",
        event="COMMIT_2PC",
        status="FLOW",
        state_hash=new_head,
        epoch=epoch,
    )
    return {"outcome": "COMMITTED", "state_hash": new_head, "leaf": leaf_hash}


def recover_from_point_zero(
    base_dir: Path,
    sigma_0: str,
    verify_signature: Callable[[str, int], bool],
) -> dict:
    """
    Hebt 'Vacuum Locked' (u = -1, is_sealed = True) in Epoche e + 1 auf
    und schaltet bei gültiger menschlicher Signatur (σ₀) direkt in FLOW (0*1, u = 1).
    """
    lock_path = base_dir / "heartbeat.lock"
    state_hash_path = base_dir / "state.hash"
    audit_log_path = base_dir / "audit.log"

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

    head_hash = state_hash_path.read_text(encoding="utf-8").strip()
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

    _append_audit_log(
        audit_log_path,
        event="RECOVER_EPOCH",
        status="FLOW",
        state_hash=head_hash,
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
# 4/4-PoC-Suite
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
        assert (base / "state.hash").read_text(encoding="utf-8").strip() == INITIAL_STATE_HASH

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
        assert (base / "state.hash").read_text(encoding="utf-8").strip() == INITIAL_STATE_HASH
        assert not (base / "state.hash.tmp").exists()
        verify_audit_chain(base / "audit.log")
    print("Test 3 (Rollback R(Δ)): PASS")


def test_4_recovery_epoch_plus_one() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        init_anchor(base)
        activate_point_zero(base, "SIG_POINT_ZERO_EPOCH_1", _demo_verifier)

        # Policy-Fault erzwingt Vacuum Locked (-1)
        res_fault = execute_transition(base, "SCOPE_ESCALATION_ATTEMPT", policy_ok=False)
        assert res_fault["outcome"] == "FAIL_CLOSED"

        # Ungültige Signatur bleibt Fail-Closed
        try:
            recover_from_point_zero(base, "UNGUELTIGE_SIG", _demo_verifier)
            raise AssertionError("PermissionError erwartet")
        except PermissionError:
            pass

        # Gültige Recovery-Freigabe in Epoche e + 1 (Epoch 2) -> direkt FLOW (0*1)
        recovered = recover_from_point_zero(base, "SIG_POINT_ZERO_EPOCH_2", _demo_verifier)
        assert recovered["status"] == "FLOW"
        assert recovered["code"] == "0*1"
        assert recovered["u_param"] == 1
        assert recovered["epoch"] == 2
        assert recovered["is_sealed"] is False

        # Regulärer Commit in Epoche 2 funktioniert wieder
        res_ok = execute_transition(base, "POST_RECOVERY_COMMIT_V2")
        assert res_ok["outcome"] == "COMMITTED"

        entries = verify_audit_chain(base / "audit.log")
        assert entries == 5
    print("Test 4 (Recovery e + 1): PASS")


if __name__ == "__main__":
    test_1_flow_and_i3_replay()
    test_2_vacuum_fail_closed()
    test_3_rollback_r_delta()
    test_4_recovery_epoch_plus_one()
    print("4/4-PoC-Suite: ALL PASS")
