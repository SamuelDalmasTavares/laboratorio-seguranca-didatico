"""Simulador DIDÁTICO de keylogger.

Diferença fundamental para um keylogger real:
  * NÃO há captura global de teclado, hooks do sistema, nem execução em
    segundo plano. O usuário digita VOLUNTARIAMENTE no terminal, com input(),
    depois de aceitar um termo de consentimento.
  * Nada é enviado pela rede. O log só é salvo no sandbox se o usuário
    pedir, e pode ser mascarado.

O objetivo é mostrar O QUE um atacante veria e COMO detectar dados sensíveis
vazados em texto (conceito de DLP — Data Loss Prevention).
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .sandbox import Sandbox


@dataclass
class KeyEvent:
    timestamp: float
    char: str

    def label(self) -> str:
        return {" ": "[ESPAÇO]", "\n": "[ENTER]", "\t": "[TAB]"}.get(self.char, self.char)


@dataclass
class Finding:
    kind: str
    value: str
    start: int
    end: int


@dataclass
class CaptureSession:
    events: list[KeyEvent] = field(default_factory=list)
    started: datetime = field(default_factory=datetime.now)

    def add_line(self, line: str, typing_seconds: float = 0.0) -> list[KeyEvent]:
        """Converte uma linha digitada em 'eventos de tecla' simulados."""
        now = time.time()
        chars = list(line) + ["\n"]
        step = typing_seconds / max(len(chars), 1)
        new = [KeyEvent(now - typing_seconds + i * step, c) for i, c in enumerate(chars)]
        self.events.extend(new)
        return new

    @property
    def text(self) -> str:
        return "".join(e.char for e in self.events)


# Padrões que uma solução de DLP (ou um atacante!) procuraria no texto.
PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("E-mail", re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")),
    ("CPF", re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b")),
    ("Cartão (formato)", re.compile(r"\b(?:\d[ -]?){13,16}\b")),
    ("Telefone", re.compile(r"\(?\b\d{2}\)?\s?9?\d{4}-?\d{4}\b")),
    ("Possível senha", re.compile(r"(?i)\b(?:senha|password|pass|pwd)\s*[:=]?\s*(\S+)")),
]


def analyze_text(text: str) -> list[Finding]:
    findings: list[Finding] = []
    taken: list[range] = []
    for kind, pattern in PATTERNS:
        for m in pattern.finditer(text):
            grp = 1 if pattern.groups else 0
            start, end = m.span(grp)
            if start == end or any(start < r.stop and end > r.start for r in taken):
                continue  # evita contar o mesmo trecho duas vezes (ex.: CPF e cartão)
            taken.append(range(start, end))
            findings.append(Finding(kind, m.group(grp), start, end))
    return sorted(findings, key=lambda f: f.start)


def mask_text(text: str, findings: list[Finding] | None = None) -> str:
    findings = analyze_text(text) if findings is None else findings
    out = list(text)
    for f in findings:
        keep = 2 if f.end - f.start > 4 else 0
        for i in range(f.start + keep, f.end):
            if not out[i].isspace():
                out[i] = "*"
    return "".join(out)


def save_log(sb: Sandbox, session: CaptureSession, masked: bool = True) -> Path:
    stamp = session.started.strftime("%Y%m%d_%H%M%S")
    path = sb.check(sb.logs_dir / f"keylog_simulado_{stamp}.txt")
    body = mask_text(session.text) if masked else session.text
    header = (
        "LOG DIDÁTICO — gerado pelo simulador com consentimento do usuário.\n"
        f"Sessão iniciada em {session.started:%d/%m/%Y %H:%M:%S}\n"
        f"Mascarado: {'sim' if masked else 'NÃO'}\n"
        + "-" * 60 + "\n"
    )
    path.write_text(header + body, encoding="utf-8")
    return path


DEFENSE_TIPS = [
    ("Autenticação multifator (MFA)", "Mesmo com a senha capturada, o atacante não entra sem o 2º fator."),
    ("Gerenciador de senhas + autopreenchimento", "A senha não é digitada, então não passa pelo teclado."),
    ("Chaves de acesso (passkeys) / FIDO2", "Não existe senha para ser digitada ou roubada."),
    ("Antivírus / EDR atualizados", "Detectam hooks de teclado (ex.: SetWindowsHookEx) e drivers suspeitos."),
    ("Revisar inicialização do sistema", "Gerenciador de Tarefas > Inicializar; Autoruns (Sysinternals)."),
    ("Monitorar tráfego de saída", "Keyloggers precisam exfiltrar dados; firewall e proxy revelam isso."),
    ("Menor privilégio", "Usar conta sem privilégios de administrador dificulta a instalação."),
    ("Inspeção física", "Keyloggers de hardware ficam entre o cabo do teclado e o computador."),
]
