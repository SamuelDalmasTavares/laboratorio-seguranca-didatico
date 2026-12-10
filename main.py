"""Ponto de entrada do Laboratório Didático de Segurança.

Uso:
    python main.py          # menu interativo
    python main.py --tour   # demonstração completa, sem interação
"""

from __future__ import annotations

import argparse
import sys

for stream in (sys.stdout, sys.stderr):
    try:
        stream.reconfigure(encoding="utf-8")  # acentos e símbolos no console do Windows
    except (AttributeError, ValueError):
        pass

from rich.prompt import Prompt  # noqa: E402

from lab import demos  # noqa: E402
from lab.sandbox import SandboxViolation  # noqa: E402

MENU = [
    ("1", "Preparar laboratório (criar arquivos fictícios)", demos.prepare_lab),
    ("2", "Ransomware: simular ataque", demos.ransomware_attack),
    ("3", "Ransomware: recuperar com a chave", demos.ransomware_recover),
    ("4", "Ransomware: tentar recuperar sem a chave", demos.ransomware_wrong_key),
    ("5", "Keylogger: simulador com consentimento", demos.keylogger_demo),
    ("6", "Defesa: detecção por entropia", demos.defense_entropy),
    ("7", "Defesa: monitoramento de integridade", demos.defense_integrity),
    ("8", "Defesa: backup / restaurar", demos.defense_backup),
    ("9", "Defesa: canário + monitor em tempo real", demos.defense_canary),
    ("10", "Prevenção: proteger arquivo (somente leitura)", demos.defense_readonly),
    ("11", "Prevenção: remover proteções somente leitura", demos.defense_clear_readonly),
    ("12", "Ver estado do sandbox", lambda auto=False: demos.show_status()),
    ("13", "Resetar laboratório", demos.reset_lab),
    ("0", "Sair", None),
]


def interactive() -> None:
    demos.banner()
    while True:
        demos.console.print()
        for key, label, _ in MENU:
            demos.console.print(f"  [bold cyan]{key:>2}[/]  {label}")
        choice = Prompt.ask("\nEscolha", choices=[k for k, _, _ in MENU], show_choices=False)
        action = next(fn for k, _, fn in MENU if k == choice)
        if action is None:
            demos.console.print("Até a próxima! 🔐")
            return
        demos.console.rule()
        try:
            action(False)
        except SandboxViolation as exc:
            demos.console.print(f"[bold red]Operação recusada pela guarda do sandbox:[/] {exc}")
        except KeyboardInterrupt:
            demos.console.print("\n[yellow]Operação cancelada.[/]")


def main() -> None:
    parser = argparse.ArgumentParser(description="Laboratório didático de segurança")
    parser.add_argument("--tour", action="store_true", help="executa a demonstração completa sem interação")
    args = parser.parse_args()
    try:
        demos.guided_tour() if args.tour else interactive()
    except KeyboardInterrupt:
        demos.console.print("\nEncerrado.")


if __name__ == "__main__":
    main()
