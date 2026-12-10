import threading
from pathlib import Path

import pytest

from lab import defense, keylogger_sim, ransomware_sim
from lab.sandbox import LOCKED_SUFFIX, Sandbox, SandboxViolation, sha256


@pytest.fixture
def sb(tmp_path: Path) -> Sandbox:
    sandbox = Sandbox.create(tmp_path / "sandbox")
    ransomware_sim.create_sample_files(sandbox)
    yield sandbox
    defense.clear_readonly_all(sandbox)


# ---------------------------------------------------------------- guarda do sandbox
def test_check_rejects_path_outside(sb: Sandbox, tmp_path: Path):
    with pytest.raises(SandboxViolation):
        sb.check(tmp_path / "fora.txt")
    with pytest.raises(SandboxViolation):
        sb.check(sb.files_dir / ".." / ".." / "fora.txt")


def test_open_requires_marker(tmp_path: Path):
    with pytest.raises(SandboxViolation):
        Sandbox.open(tmp_path)


def test_create_refuses_non_empty_foreign_folder(tmp_path: Path):
    (tmp_path / "documento_do_usuario.txt").write_text("não mexa")
    with pytest.raises(SandboxViolation):
        Sandbox.create(tmp_path)


def test_register_rejects_path_traversal(sb: Sandbox):
    with pytest.raises(SandboxViolation):
        sb.register_file("../escape.txt", b"x")


def test_attack_ignores_files_not_in_manifest(sb: Sandbox):
    extra = sb.files_dir / "arquivo_extra.txt"
    extra.write_text("não está no manifesto")
    ransomware_sim.encrypt_files(sb, ransomware_sim.generate_key(sb))
    assert extra.read_text() == "não está no manifesto"


# ------------------------------------------------------------------------ ransomware
def test_encrypt_and_decrypt_roundtrip(sb: Sandbox):
    manifest = sb.load_manifest()
    key = ransomware_sim.generate_key(sb)
    report = ransomware_sim.encrypt_files(sb, key)
    assert sorted(report.encrypted) == sorted(manifest)
    assert all((sb.files_dir / n).exists() is False for n in manifest)
    assert len(ransomware_sim.locked_files(sb)) == len(manifest)

    rec = ransomware_sim.decrypt_files(sb, key)
    assert sorted(rec.hash_ok) == sorted(manifest)
    assert ransomware_sim.locked_files(sb) == []
    for name, h in manifest.items():
        assert sha256((sb.files_dir / name).read_bytes()) == h


def test_wrong_key_fails(sb: Sandbox):
    ransomware_sim.encrypt_files(sb, ransomware_sim.generate_key(sb))
    rec = ransomware_sim.decrypt_files(sb, ransomware_sim.Fernet.generate_key())
    assert rec.restored == []
    assert len(rec.failed) == len(sb.load_manifest())


def test_readonly_blocks_encryption(sb: Sandbox):
    target = sorted(sb.load_manifest())[0]
    defense.set_readonly(sb, target)
    report = ransomware_sim.encrypt_files(sb, ransomware_sim.generate_key(sb))
    assert target in report.blocked
    assert (sb.files_dir / target).exists()


# --------------------------------------------------------------------------- defesa
def test_entropy_detects_encrypted(sb: Sandbox):
    assert not any(s.suspicious for s in defense.scan_files(sb))
    ransomware_sim.encrypt_files(sb, ransomware_sim.generate_key(sb))
    locked = [s for s in defense.scan_files(sb) if s.name.endswith(LOCKED_SUFFIX)]
    assert locked and all(s.suspicious and s.fernet_header for s in locked)


def test_shannon_entropy_bounds():
    assert defense.shannon_entropy(b"") == 0
    assert defense.shannon_entropy(b"aaaa") == 0
    assert defense.shannon_entropy(bytes(range(256))) == pytest.approx(8.0)


def test_integrity_mass_change(sb: Sandbox):
    defense.create_baseline(sb)
    assert defense.check_integrity(sb).change_ratio == 0
    ransomware_sim.encrypt_files(sb, ransomware_sim.generate_key(sb))
    rep = defense.check_integrity(sb)
    assert rep.mass_change and rep.removed


def test_backup_restore(sb: Sandbox):
    defense.create_backup(sb)
    ransomware_sim.encrypt_files(sb, ransomware_sim.generate_key(sb))
    sb.key_file.unlink()  # chave "perdida"
    rep = defense.restore_backup(sb)
    assert sorted(rep.restored) == sorted(sb.load_manifest())
    assert ransomware_sim.locked_files(sb) == []


def test_canary_monitor_stops_attack(sb: Sandbox):
    defense.create_canary(sb)
    stop = threading.Event()
    monitor = defense.CanaryMonitor(sb, stop, interval=0.01)
    monitor.start()
    report = ransomware_sim.encrypt_files(sb, ransomware_sim.generate_key(sb), delay=0.3, stop_event=stop)
    monitor.stop()
    assert report.interrupted
    assert defense.CANARY_NAME in report.encrypted
    assert len(report.encrypted) < len(sb.load_manifest())


def test_reset_only_clears_sandbox(sb: Sandbox, tmp_path: Path):
    outside = tmp_path / "fora.txt"
    outside.write_text("intocado")
    defense.create_backup(sb)
    defense.reset_sandbox(sb)
    assert list(sb.root.iterdir()) == []
    assert outside.read_text() == "intocado"


# ------------------------------------------------------------------------ keylogger
def test_analyze_and_mask():
    text = "email aluno@exemplo.com senha: Segredo123 cpf 123.456.789-09"
    kinds = {f.kind for f in keylogger_sim.analyze_text(text)}
    assert {"E-mail", "Possível senha", "CPF"} <= kinds
    masked = keylogger_sim.mask_text(text)
    assert "Segredo123" not in masked and "aluno@exemplo.com" not in masked


def test_session_and_log(sb: Sandbox):
    session = keylogger_sim.CaptureSession()
    session.add_line("senha: abc12345")
    assert session.text == "senha: abc12345\n"
    path = keylogger_sim.save_log(sb, session, masked=True)
    assert path.parent == sb.logs_dir
    assert "abc12345" not in path.read_text(encoding="utf-8")
