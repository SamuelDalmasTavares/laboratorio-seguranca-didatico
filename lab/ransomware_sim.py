"""Simulador DIDÁTICO de ransomware.

O que este módulo faz:
  * cria arquivos fictícios dentro do sandbox do projeto;
  * criptografa SOMENTE esses arquivos (registrados no manifesto) com Fernet;
  * recupera os arquivos com a chave e confere o SHA-256 de cada um.

O que este módulo NÃO faz (e nunca deve fazer):
  * percorrer discos, pastas do usuário ou compartilhamentos de rede;
  * apagar cópias de sombra, desativar antivírus, se ocultar ou persistir;
  * enviar a chave para qualquer lugar. A chave fica visível no sandbox.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from cryptography.fernet import Fernet, InvalidToken

from .sandbox import LOCKED_SUFFIX, NOTE_NAME, Sandbox, sha256

SAMPLE_FILES: dict[str, str] = {
    "relatorio_financeiro_FICTICIO.txt": (
        "RELATÓRIO FINANCEIRO — EMPRESA FICTÍCIA EXEMPLO LTDA\n"
        "Todos os valores abaixo são inventados para fins didáticos.\n\n"
        + "".join(f"Mês {m:02d}: receita R$ {m * 1234.56:,.2f} | despesa R$ {m * 987.65:,.2f}\n"
                  for m in range(1, 13))
    ),
    "clientes_ficticios.csv": "id;nome;cidade\n" + "".join(
        f"{i};Cliente Exemplo {i};Cidade Fictícia {i % 5}\n" for i in range(1, 41)
    ),
    "tcc_rascunho.md": (
        "# Meu TCC (rascunho fictício)\n\n"
        + "Este parágrafo representa meses de trabalho que seriam perdidos sem backup. " * 25
    ),
    "configuracao_app.json": (
        '{\n  "app": "exemplo",\n  "versao": "1.0.0",\n  "tema": "escuro",\n'
        '  "observacao": "arquivo fictício criado pelo laboratório"\n}\n'
    ),
    "lista_de_compras.txt": "arroz\nfeijão\ncafé\nleite\npão\nfrutas\nlegumes\n" * 6,
    "notas_de_aula.txt": (
        "Aula de Segurança da Informação\n"
        "- Tríade CIA: confidencialidade, integridade, disponibilidade.\n"
        "- Ransomware ataca principalmente a DISPONIBILIDADE dos dados.\n"
        "- Keylogger ataca principalmente a CONFIDENCIALIDADE.\n"
    ) * 8,
}

EDUCATIONAL_NOTE = """\
============================================================
  AVISO EDUCACIONAL — SIMULAÇÃO DE RANSOMWARE
============================================================

Os arquivos desta pasta foram criptografados por um SIMULADOR
didático. Nada fora da pasta do laboratório foi tocado.

Em um ataque REAL, esta seria a "nota de resgate", exigindo
pagamento (geralmente em criptomoeda) em troca da chave.

O que fazer em um incidente real:
  1. Isolar a máquina da rede (desconectar cabo/Wi-Fi).
  2. NÃO pagar o resgate: não há garantia de recuperação e
     o pagamento financia o crime.
  3. Acionar a equipe de TI/segurança e registrar ocorrência
     (no Brasil: delegacia de crimes cibernéticos; CERT.br).
  4. Restaurar a partir de backups offline e verificados.
  5. Investigar a porta de entrada (phishing, RDP exposto,
     software desatualizado) antes de reconectar.

Para recuperar ESTA simulação, use o menu do laboratório:
  "Recuperar com a chave" ou "Restaurar backup".
============================================================
"""


@dataclass
class AttackReport:
    encrypted: list[str] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    interrupted: bool = False


@dataclass
class RecoveryReport:
    restored: list[str] = field(default_factory=list)
    hash_ok: list[str] = field(default_factory=list)
    hash_mismatch: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)


ProgressFn = Callable[[str, bytes, bytes], None]


def create_sample_files(sb: Sandbox) -> list[str]:
    for name, content in SAMPLE_FILES.items():
        sb.register_file(name, content.encode("utf-8"))
    return list(SAMPLE_FILES)


def generate_key(sb: Sandbox) -> bytes:
    """Gera a chave e a salva no sandbox, à vista do aluno.

    Um ransomware real guardaria a chave no servidor do criminoso; aqui ela fica
    disponível de propósito, para que a recuperação seja sempre possível.
    """
    key = Fernet.generate_key()
    sb.check(sb.key_file).write_bytes(key)
    return key


def load_key(sb: Sandbox) -> bytes | None:
    path = sb.check(sb.key_file)
    return path.read_bytes().strip() if path.exists() else None


def encrypt_files(
    sb: Sandbox,
    key: bytes,
    delay: float = 0.0,
    stop_event: threading.Event | None = None,
    on_progress: ProgressFn | None = None,
) -> AttackReport:
    """Criptografa os arquivos fictícios do manifesto, um por um."""
    fernet = Fernet(key)
    report = AttackReport()
    for name in sorted(sb.load_manifest()):
        if stop_event is not None and stop_event.is_set():
            report.interrupted = True
            break
        src = sb.check(sb.files_dir / name)
        if not src.exists():
            report.skipped.append(name)
            continue
        data = src.read_bytes()
        token = fernet.encrypt(data)
        dst = sb.check(src.with_name(src.name + LOCKED_SUFFIX))
        try:
            # Sobrescreve no lugar (como muitas famílias reais) e depois renomeia.
            # Um arquivo somente leitura faz o open() falhar -> ataque bloqueado.
            with open(src, "r+b") as fh:
                fh.write(token)
                fh.truncate()
            src.rename(dst)
        except PermissionError:
            report.blocked.append(name)
            continue
        report.encrypted.append(name)
        if on_progress:
            on_progress(name, data, token)
        if delay:
            time.sleep(delay)
    if report.encrypted:
        sb.check(sb.files_dir / NOTE_NAME).write_text(EDUCATIONAL_NOTE, encoding="utf-8")
    return report


def decrypt_files(sb: Sandbox, key: bytes) -> RecoveryReport:
    """Descriptografa os arquivos .bloqueado e valida o SHA-256 original."""
    fernet = Fernet(key)
    manifest = sb.load_manifest()
    report = RecoveryReport()
    for name, expected_hash in sorted(manifest.items()):
        locked = sb.check(sb.files_dir / (name + LOCKED_SUFFIX))
        if not locked.exists():
            continue
        try:
            data = fernet.decrypt(locked.read_bytes())
        except InvalidToken:
            report.failed.append(name)
            continue
        original = sb.check(sb.files_dir / name)
        original.write_bytes(data)
        locked.unlink()
        report.restored.append(name)
        (report.hash_ok if sha256(data) == expected_hash else report.hash_mismatch).append(name)
    if not any(p.name.endswith(LOCKED_SUFFIX) for p in sb.list_files()):
        note = sb.check(sb.files_dir / NOTE_NAME)
        if note.exists():
            note.unlink()
    return report


def locked_files(sb: Sandbox) -> list[str]:
    return [p.name for p in sb.list_files() if p.name.endswith(LOCKED_SUFFIX)]
