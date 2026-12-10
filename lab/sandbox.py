"""Guarda de segurança do laboratório.

TODA operação de arquivo do laboratório passa por esta classe. Ela garante que:

* o laboratório só atua dentro de uma pasta dedicada (o "sandbox"), marcada
  com um arquivo-marcador criado pelo próprio laboratório;
* caminhos fora do sandbox, links simbólicos e arquivos grandes são recusados;
* o simulador de ransomware só toca em arquivos que o próprio laboratório
  criou e registrou no manifesto (nunca em arquivos do usuário).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SANDBOX = PROJECT_ROOT / "sandbox"

MARKER_NAME = "LAB_SANDBOX.txt"
MARKER_TEXT = (
    "Esta pasta pertence ao Laboratório Didático de Segurança.\n"
    "Ela contém apenas arquivos FICTÍCIOS gerados pelo laboratório.\n"
    "O laboratório se recusa a operar em qualquer pasta sem este marcador.\n"
)
LOCKED_SUFFIX = ".bloqueado"
NOTE_NAME = "LEIA_ME_AVISO_EDUCACIONAL.txt"
MAX_FILE_BYTES = 256 * 1024  # arquivos fictícios são pequenos; nada acima disso é tocado


class SandboxViolation(PermissionError):
    """Disparada quando uma operação tentaria sair do sandbox."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Sandbox:
    root: Path

    # ------------------------------------------------------------------ criação
    @classmethod
    def create(cls, root: Path | str = DEFAULT_SANDBOX) -> "Sandbox":
        root = Path(root).resolve()
        if root == Path(root.anchor) or root == Path.home().resolve():
            raise SandboxViolation(f"Recusado: {root} não pode ser usado como sandbox.")
        root.mkdir(parents=True, exist_ok=True)
        marker = root / MARKER_NAME
        if not marker.exists():
            if any(root.iterdir()):
                raise SandboxViolation(
                    f"Recusado: {root} já contém arquivos e não é um sandbox do laboratório."
                )
            marker.write_text(MARKER_TEXT, encoding="utf-8")
        sb = cls(root)
        for d in (sb.files_dir, sb.backup_dir, sb.logs_dir):
            d.mkdir(exist_ok=True)
        return sb

    @classmethod
    def open(cls, root: Path | str = DEFAULT_SANDBOX) -> "Sandbox":
        root = Path(root).resolve()
        if not (root / MARKER_NAME).is_file():
            raise SandboxViolation(
                f"{root} não é um sandbox do laboratório. Use a opção 'Preparar laboratório'."
            )
        return cls(root)

    @staticmethod
    def exists(root: Path | str = DEFAULT_SANDBOX) -> bool:
        return (Path(root) / MARKER_NAME).is_file()

    # ------------------------------------------------------------------ caminhos
    @property
    def files_dir(self) -> Path:
        return self.root / "arquivos_ficticios"

    @property
    def backup_dir(self) -> Path:
        return self.root / "backups"

    @property
    def logs_dir(self) -> Path:
        return self.root / "logs"

    @property
    def key_file(self) -> Path:
        return self.root / "chave_didatica.key"

    @property
    def manifest_file(self) -> Path:
        return self.root / "manifesto.json"

    @property
    def baseline_file(self) -> Path:
        return self.root / "baseline_integridade.json"

    # ------------------------------------------------------------------ guarda
    def check(self, path: Path | str) -> Path:
        """Valida um caminho e devolve sua forma absoluta, ou dispara SandboxViolation."""
        p = Path(path)
        if not p.is_absolute():
            p = self.root / p
        if p.is_symlink():
            raise SandboxViolation(f"Recusado: {p} é um link simbólico.")
        resolved = p.resolve()
        if resolved != self.root and self.root not in resolved.parents:
            raise SandboxViolation(f"Recusado: {resolved} está fora do sandbox {self.root}.")
        if resolved.is_file() and resolved.stat().st_size > MAX_FILE_BYTES:
            raise SandboxViolation(f"Recusado: {resolved.name} é maior que o limite didático.")
        return resolved

    # ------------------------------------------------------------------ manifesto
    def load_manifest(self) -> dict[str, str]:
        """Nome do arquivo fictício -> SHA-256 do conteúdo original."""
        if not self.manifest_file.exists():
            return {}
        return json.loads(self.manifest_file.read_text(encoding="utf-8"))

    def save_manifest(self, manifest: dict[str, str]) -> None:
        self.manifest_file.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    def register_file(self, name: str, data: bytes) -> Path:
        """Cria um arquivo fictício e o registra no manifesto."""
        if "/" in name or "\\" in name or name.startswith("."):
            raise SandboxViolation(f"Nome inválido: {name}")
        path = self.check(self.files_dir / name)
        path.write_bytes(data)
        manifest = self.load_manifest()
        manifest[name] = sha256(data)
        self.save_manifest(manifest)
        return path

    def list_files(self) -> list[Path]:
        if not self.files_dir.exists():
            return []
        return sorted(p for p in self.files_dir.iterdir() if p.is_file() and not p.is_symlink())
