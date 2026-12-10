"""Técnicas DEFENSIVAS: detecção, prevenção e recuperação.

Detecção
  * Entropia de Shannon: dados criptografados parecem aleatórios.
  * Assinatura de formato: tokens Fernet começam com "gAAAAA".
  * Integridade (FIM): baseline de hashes SHA-256 e comparação posterior.
  * Arquivo canário (honeyfile): isca cuja alteração dispara um alarme.
  * Monitor em tempo real: observa o canário e interrompe o "ataque".

Prevenção
  * Atributo somente leitura (demonstração do princípio de menor privilégio).
  * Backups versionados (regra 3-2-1).

Recuperação
  * Restauração do backup com verificação de hash.
"""

from __future__ import annotations

import json
import math
import os
import shutil
import stat
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .sandbox import LOCKED_SUFFIX, NOTE_NAME, Sandbox, sha256

CANARY_NAME = "000_CANARIO_nao_alterar.txt"
CANARY_CONTENT = (
    "Arquivo canário (honeyfile) do laboratório.\n"
    "Nenhum usuário legítimo deveria alterá-lo. Se ele mudar, algo está\n"
    "modificando arquivos em massa — possível ransomware.\n"
)
FERNET_PREFIX = b"gAAAAA"
ENTROPY_ALERT = 5.5  # bits/byte. Texto comum: ~4-5. Base64 aleatório: ~6. Binário cifrado: ~8.
MASS_CHANGE_RATIO = 0.5


# ======================================================================= detecção
def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


@dataclass
class FileScan:
    name: str
    size: int
    entropy: float
    fernet_header: bool
    suspicious_ext: bool

    @property
    def suspicious(self) -> bool:
        return self.fernet_header or self.suspicious_ext or self.entropy >= ENTROPY_ALERT


def scan_files(sb: Sandbox) -> list[FileScan]:
    result = []
    for path in sb.list_files():
        path = sb.check(path)
        data = path.read_bytes()
        result.append(
            FileScan(
                name=path.name,
                size=len(data),
                entropy=shannon_entropy(data),
                fernet_header=data.startswith(FERNET_PREFIX),
                suspicious_ext=path.name.endswith(LOCKED_SUFFIX),
            )
        )
    return result


def create_baseline(sb: Sandbox) -> dict[str, str]:
    baseline = {p.name: sha256(sb.check(p).read_bytes()) for p in sb.list_files()}
    sb.check(sb.baseline_file).write_text(json.dumps(baseline, indent=2), encoding="utf-8")
    return baseline


@dataclass
class IntegrityReport:
    unchanged: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)

    @property
    def change_ratio(self) -> float:
        total = len(self.unchanged) + len(self.modified) + len(self.removed)
        return (len(self.modified) + len(self.removed)) / total if total else 0.0

    @property
    def mass_change(self) -> bool:
        return self.change_ratio >= MASS_CHANGE_RATIO


def check_integrity(sb: Sandbox) -> IntegrityReport | None:
    if not sb.baseline_file.exists():
        return None
    baseline: dict[str, str] = json.loads(sb.baseline_file.read_text(encoding="utf-8"))
    current = {p.name: sha256(sb.check(p).read_bytes()) for p in sb.list_files()}
    rep = IntegrityReport()
    for name, h in baseline.items():
        if name not in current:
            rep.removed.append(name)
        elif current[name] != h:
            rep.modified.append(name)
        else:
            rep.unchanged.append(name)
    rep.added = sorted(set(current) - set(baseline))
    return rep


def create_canary(sb: Sandbox) -> Path:
    return sb.register_file(CANARY_NAME, CANARY_CONTENT.encode("utf-8"))


def canary_intact(sb: Sandbox) -> bool:
    path = sb.check(sb.files_dir / CANARY_NAME)
    return path.exists() and path.read_bytes() == CANARY_CONTENT.encode("utf-8")


class CanaryMonitor(threading.Thread):
    """Observa o canário e, se ele mudar, sinaliza a interrupção do processo suspeito.

    Em um EDR real a resposta seria matar o processo e isolar a máquina; aqui
    a resposta é acionar um threading.Event que o simulador respeita.
    """

    def __init__(self, sb: Sandbox, stop_event: threading.Event, interval: float = 0.05):
        super().__init__(daemon=True)
        self.sb = sb
        self.stop_event = stop_event
        self.interval = interval
        self.detected_at: float | None = None
        self._finished = threading.Event()

    def run(self) -> None:
        while not self._finished.is_set():
            if not canary_intact(self.sb):
                self.detected_at = time.time()
                self.stop_event.set()
                return
            time.sleep(self.interval)

    def stop(self) -> None:
        self._finished.set()


# ====================================================================== prevenção
def set_readonly(sb: Sandbox, name: str, readonly: bool = True) -> None:
    path = sb.check(sb.files_dir / name)
    mode = stat.S_IREAD if readonly else stat.S_IREAD | stat.S_IWRITE
    os.chmod(path, mode)


def clear_readonly_all(sb: Sandbox) -> None:
    for p in sb.list_files():
        os.chmod(sb.check(p), stat.S_IREAD | stat.S_IWRITE)


def is_readonly(path: Path) -> bool:
    return not os.access(path, os.W_OK)


# =================================================================== recuperação
def create_backup(sb: Sandbox) -> Path:
    """Copia os arquivos fictícios originais para backups/<data_hora>/."""
    manifest = sb.load_manifest()
    dest = sb.check(sb.backup_dir / datetime.now().strftime("%Y%m%d_%H%M%S_%f"))
    dest.mkdir(parents=True)
    for name in manifest:
        src = sb.check(sb.files_dir / name)
        if src.exists() and sha256(src.read_bytes()) == manifest[name]:
            shutil.copy2(src, sb.check(dest / name))
    # Em produção: cópia offline/imutável, fora do alcance do ransomware.
    for p in dest.iterdir():
        os.chmod(p, stat.S_IREAD)
    return dest


def list_backups(sb: Sandbox) -> list[Path]:
    if not sb.backup_dir.exists():
        return []
    return sorted((p for p in sb.backup_dir.iterdir() if p.is_dir()), reverse=True)


@dataclass
class RestoreReport:
    restored: list[str] = field(default_factory=list)
    hash_mismatch: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    removed_locked: list[str] = field(default_factory=list)


def restore_backup(sb: Sandbox, backup: Path | None = None) -> RestoreReport | None:
    backups = list_backups(sb)
    if backup is None:
        if not backups:
            return None
        backup = backups[0]
    backup = sb.check(backup)
    manifest = sb.load_manifest()
    rep = RestoreReport()
    for name, expected in manifest.items():
        src = sb.check(backup / name)
        if not src.exists():
            rep.missing.append(name)
            continue
        data = src.read_bytes()
        if sha256(data) != expected:
            rep.hash_mismatch.append(name)
            continue
        dst = sb.check(sb.files_dir / name)
        if dst.exists():
            os.chmod(dst, stat.S_IREAD | stat.S_IWRITE)
        dst.write_bytes(data)
        rep.restored.append(name)
        locked = sb.check(sb.files_dir / (name + LOCKED_SUFFIX))
        if locked.exists():
            os.chmod(locked, stat.S_IREAD | stat.S_IWRITE)
            locked.unlink()
            rep.removed_locked.append(locked.name)
    note = sb.check(sb.files_dir / NOTE_NAME)
    if note.exists() and not any(p.name.endswith(LOCKED_SUFFIX) for p in sb.list_files()):
        note.unlink()
    return rep


def reset_sandbox(sb: Sandbox) -> None:
    """Apaga TODO o conteúdo do sandbox (e somente dele)."""
    root = sb.check(sb.root)
    for child in list(root.iterdir()):
        child = sb.check(child)
        if child.is_dir():
            for dirpath, _dirs, files in os.walk(child):
                for f in files:
                    os.chmod(os.path.join(dirpath, f), stat.S_IREAD | stat.S_IWRITE)
            shutil.rmtree(child)
        else:
            os.chmod(child, stat.S_IREAD | stat.S_IWRITE)
            child.unlink()
