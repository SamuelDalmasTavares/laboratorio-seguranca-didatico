"""Camada visual (terminal) do laboratório, usando a biblioteca Rich."""

from __future__ import annotations

import threading
import time

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from . import defense, keylogger_sim, ransomware_sim
from .sandbox import LOCKED_SUFFIX, Sandbox, SandboxViolation

console = Console()


def _preview(data: bytes, n: int = 48) -> str:
    text = data[:n].decode("utf-8", errors="replace").replace("\n", "⏎")
    return text + ("…" if len(data) > n else "")


def _entropy_bar(value: float) -> Text:
    filled = int(round(value))
    color = "red" if value >= defense.ENTROPY_ALERT else "green"
    return Text("█" * filled + "░" * (8 - filled) + f" {value:.2f}", style=color)


def _require_sandbox() -> Sandbox | None:
    if not Sandbox.exists():
        console.print("[yellow]Laboratório ainda não preparado. Use a opção 1 primeiro.[/]")
        return None
    return Sandbox.open()


def _pause(auto: bool) -> None:
    if not auto:
        Prompt.ask("\n[dim]Pressione Enter para continuar[/]", default="", show_default=False)


# ============================================================================ geral
def banner() -> None:
    console.print(
        Panel.fit(
            "[bold cyan]LABORATÓRIO DIDÁTICO DE SEGURANÇA[/]\n"
            "Ransomware • Keylogger • Defesa\n\n"
            "[dim]Uso exclusivamente educacional. Todas as operações ficam restritas\n"
            "à pasta [bold]sandbox/[/] do projeto e a arquivos FICTÍCIOS criados por ele.[/]",
            border_style="cyan",
        )
    )


def show_status() -> None:
    sb = _require_sandbox()
    if not sb:
        return
    table = Table(title=f"Sandbox: {sb.root}", show_lines=False)
    table.add_column("Arquivo")
    table.add_column("Bytes", justify="right")
    table.add_column("Estado")
    manifest = sb.load_manifest()
    for p in sb.list_files():
        if p.name.endswith(LOCKED_SUFFIX):
            state = "[red]CRIPTOGRAFADO[/]"
        elif p.name in manifest:
            state = "[yellow]somente leitura[/]" if defense.is_readonly(p) else "[green]normal[/]"
        else:
            state = "[dim]extra[/]"
        table.add_row(p.name, str(p.stat().st_size), state)
    console.print(table)
    key = ransomware_sim.load_key(sb)
    console.print(f"Chave didática: {'[green]presente[/]' if key else '[red]ausente[/]'}"
                  f"   Backups: {len(defense.list_backups(sb))}"
                  f"   Baseline: {'sim' if sb.baseline_file.exists() else 'não'}")


def prepare_lab(auto: bool = False) -> Sandbox:
    sb = Sandbox.create()
    names = ransomware_sim.create_sample_files(sb)
    console.print(Panel(
        "\n".join(f"• {n}" for n in names),
        title=f"[green]{len(names)} arquivos fictícios criados em {sb.files_dir}[/]",
    ))
    console.print("[dim]Os hashes SHA-256 de cada arquivo foram gravados em manifesto.json.\n"
                  "Somente arquivos do manifesto podem ser tocados pelo simulador.[/]")
    return sb


def reset_lab(auto: bool = False) -> None:
    sb = _require_sandbox()
    if not sb:
        return
    if auto or Confirm.ask("Apagar TODO o conteúdo de sandbox/ (somente essa pasta)?", default=False):
        defense.reset_sandbox(sb)
        console.print("[green]Sandbox limpo.[/]")


# ======================================================================= ransomware
def ransomware_attack(auto: bool = False, delay: float = 0.4) -> None:
    sb = _require_sandbox()
    if not sb:
        return
    if ransomware_sim.locked_files(sb):
        console.print("[yellow]Já existem arquivos criptografados. Recupere-os primeiro.[/]")
        return
    console.print(Panel(
        "1. Gerar uma chave simétrica (Fernet = AES-128-CBC + HMAC-SHA256)\n"
        "2. Ler cada arquivo fictício, criptografá-lo e sobrescrevê-lo\n"
        f"3. Renomear para *{LOCKED_SUFFIX}\n"
        "4. Deixar um aviso (em um ataque real, a nota de resgate)",
        title="[red]Simulação de ataque — o que vai acontecer[/]",
    ))
    if not auto and not Confirm.ask("Iniciar a simulação nos arquivos fictícios?", default=True):
        return
    key = ransomware_sim.generate_key(sb)
    console.print(f"Chave gerada e salva [bold]à vista[/] em {sb.key_file.name}: [dim]{key.decode()}[/]")

    table = Table(title="Arquivos sendo criptografados")
    table.add_column("Arquivo")
    table.add_column("Antes (texto legível)", style="green")
    table.add_column("Depois (token Fernet)", style="red")
    table.add_column("Entropia antes → depois")

    def on_progress(name: str, before: bytes, after: bytes) -> None:
        e1, e2 = defense.shannon_entropy(before), defense.shannon_entropy(after)
        table.add_row(name, _preview(before, 28), _preview(after, 28), f"{e1:.2f} → {e2:.2f}")
        console.print(f"  [red]criptografado:[/] {name}")

    report = ransomware_sim.encrypt_files(sb, key, delay=delay, on_progress=on_progress)
    console.print(table)
    if report.blocked:
        console.print(f"[green]Bloqueados pela proteção somente leitura:[/] {', '.join(report.blocked)}")
    console.print(f"[bold red]{len(report.encrypted)} arquivos criptografados.[/] "
                  f"Leia sandbox/arquivos_ficticios/{ransomware_sim.NOTE_NAME}")
    _pause(auto)


def ransomware_recover(auto: bool = False) -> None:
    sb = _require_sandbox()
    if not sb:
        return
    if not ransomware_sim.locked_files(sb):
        console.print("[yellow]Não há arquivos criptografados.[/]")
        return
    key = ransomware_sim.load_key(sb)
    if not key:
        console.print("[red]A chave foi perdida![/] Sem ela, só o backup salva. "
                      "Use 'Defesa: backup / restaurar'.")
        return
    rep = ransomware_sim.decrypt_files(sb, key)
    table = Table(title="Recuperação com a chave")
    table.add_column("Arquivo")
    table.add_column("Integridade (SHA-256)")
    for n in rep.hash_ok:
        table.add_row(n, "[green]idêntico ao original[/]")
    for n in rep.hash_mismatch:
        table.add_row(n, "[red]diferente do original[/]")
    for n in rep.failed:
        table.add_row(n, "[red]falha ao descriptografar[/]")
    console.print(table)
    _pause(auto)


def ransomware_wrong_key(auto: bool = False) -> None:
    sb = _require_sandbox()
    if not sb:
        return
    if not ransomware_sim.locked_files(sb):
        console.print("[yellow]Criptografe os arquivos primeiro (opção 2).[/]")
        return
    wrong = ransomware_sim.Fernet.generate_key()
    rep = ransomware_sim.decrypt_files(sb, wrong)
    console.print(Panel(
        f"Tentativa com uma chave aleatória: [red]{len(rep.failed)} falhas[/], "
        f"{len(rep.restored)} recuperados.\n\n"
        "O Fernet autentica cada token com HMAC: uma chave errada é rejeitada\n"
        "(InvalidToken) e não há atalho. Força bruta em 128 bits é inviável.\n"
        "[bold]Lição:[/] sem a chave, a única saída confiável é o BACKUP.",
        title="Recuperar sem a chave",
    ))
    if not auto and Confirm.ask("Simular também a PERDA da chave (apagar chave_didatica.key)?",
                                default=False):
        sb.check(sb.key_file).unlink(missing_ok=True)
        console.print("[red]Chave apagada.[/] Agora tente 'Defesa: backup / restaurar'.")
    _pause(auto)


# ======================================================================== keylogger
SAMPLE_INPUT = [
    "bom dia, vou acessar o banco",
    "usuario: aluno.exemplo@email.com",
    "senha: Exemplo#2024",
    "cpf 123.456.789-09 cartao 4111 1111 1111 1111",
]


def keylogger_demo(auto: bool = False) -> None:
    console.print(Panel(
        "Este é um [bold]SIMULADOR[/]. Ele NÃO captura o teclado do sistema, não roda em\n"
        "segundo plano e não envia nada. Ele só registra o que você digitar\n"
        "[bold]aqui, neste terminal, voluntariamente[/], para mostrar o que um\n"
        "keylogger real veria.\n\n"
        "[yellow]Não digite senhas ou dados reais.[/] Use dados inventados.\n"
        "Digite [bold]/sair[/] para terminar.",
        title="[magenta]Simulador de keylogger — termo de consentimento[/]",
    ))
    if not auto and not Confirm.ask("Você concorda em participar da demonstração?", default=True):
        return
    session = keylogger_sim.CaptureSession()
    lines = iter(SAMPLE_INPUT) if auto else None
    while True:
        if auto:
            line = next(lines, None)
            if line is None:
                break
            console.print(f"[bold]você digita>[/] {escape(line)}")
            elapsed = 0.8
        else:
            t0 = time.time()
            line = Prompt.ask("[bold]você digita>[/]")
            elapsed = time.time() - t0
            if line.strip() == "/sair":
                break
        events = session.add_line(line, typing_seconds=elapsed)
        view = Text("  visão do 'atacante': ", style="dim")
        for ev in events:
            view.append(ev.label(), style="bold red" if len(ev.char) == 1 and ev.char.strip() else "dim")
            view.append(" ")
        console.print(view)
        for f in keylogger_sim.analyze_text(line):
            console.print(f"    [yellow]Alerta: dado sensível detectado:[/] {f.kind} → [red]{escape(f.value)}[/]")

    if not session.events:
        return
    findings = keylogger_sim.analyze_text(session.text)
    table = Table(title=f"Resumo: {len(session.events)} 'teclas' registradas")
    table.add_column("Tipo")
    table.add_column("Valor capturado", style="red")
    table.add_column("Valor mascarado (DLP)", style="green")
    for f in findings:
        table.add_row(f.kind, escape(f.value), escape(keylogger_sim.mask_text(f.value, [
            keylogger_sim.Finding(f.kind, f.value, 0, len(f.value))])))
    console.print(table)
    console.print(Panel(escape(keylogger_sim.mask_text(session.text)), title="Texto completo mascarado"))

    if auto or Confirm.ask("Salvar o log (mascarado) em sandbox/logs/?", default=False):
        sb = Sandbox.open() if Sandbox.exists() else Sandbox.create()
        path = keylogger_sim.save_log(sb, session, masked=True)
        console.print(f"Log salvo em [bold]{path}[/]")

    tips = Table(title="Como se defender de keyloggers reais", show_lines=True)
    tips.add_column("Defesa", style="cyan")
    tips.add_column("Por que funciona")
    for a, b in keylogger_sim.DEFENSE_TIPS:
        tips.add_row(a, b)
    console.print(tips)
    _pause(auto)


# =========================================================================== defesa
def defense_entropy(auto: bool = False) -> None:
    sb = _require_sandbox()
    if not sb:
        return
    table = Table(title="Detecção por entropia e assinatura")
    table.add_column("Arquivo")
    table.add_column("Entropia (bits/byte)")
    table.add_column("Cabeçalho Fernet")
    table.add_column("Extensão suspeita")
    table.add_column("Veredito")
    for s in defense.scan_files(sb):
        table.add_row(
            s.name, _entropy_bar(s.entropy),
            "sim" if s.fernet_header else "não",
            "sim" if s.suspicious_ext else "não",
            "[red]SUSPEITO[/]" if s.suspicious else "[green]ok[/]",
        )
    console.print(table)
    console.print(f"[dim]Limite de alerta: {defense.ENTROPY_ALERT} bits/byte. Texto comum fica entre 4 e 5;\n"
                  "tokens Fernet (base64) ficam perto de 6; cifra binária bruta chega a ~8.[/]")
    _pause(auto)


def defense_integrity(auto: bool = False) -> None:
    sb = _require_sandbox()
    if not sb:
        return
    rep = defense.check_integrity(sb)
    if rep is None or (not auto and Confirm.ask("Recriar a baseline com o estado atual?", default=False)):
        defense.create_baseline(sb)
        console.print("[green]Baseline de hashes criada.[/] Faça um ataque e rode esta opção de novo.")
        if rep is None:
            _pause(auto)
            return
        rep = defense.check_integrity(sb)
    table = Table(title="Monitoramento de integridade (FIM)")
    table.add_column("Situação")
    table.add_column("Arquivos")
    table.add_row("[green]inalterados[/]", "\n".join(rep.unchanged) or "-")
    table.add_row("[yellow]modificados[/]", "\n".join(rep.modified) or "-")
    table.add_row("[red]removidos[/]", "\n".join(rep.removed) or "-")
    table.add_row("[magenta]novos[/]", "\n".join(rep.added) or "-")
    console.print(table)
    if rep.mass_change:
        console.print(f"[bold red]ALERTA:[/] {rep.change_ratio:.0%} dos arquivos mudaram/sumiram de uma vez "
                      "— comportamento compatível com ransomware.")
    else:
        console.print(f"Taxa de alteração: {rep.change_ratio:.0%} (abaixo do limiar de alerta).")
    _pause(auto)


def defense_backup(auto: bool = False) -> None:
    sb = _require_sandbox()
    if not sb:
        return
    choice = "1" if auto else Prompt.ask("1) Criar backup   2) Restaurar último backup", choices=["1", "2"])
    if choice == "1":
        if ransomware_sim.locked_files(sb):
            console.print("[yellow]Atenção:[/] arquivos criptografados não entram no backup "
                          "(só originais íntegros, conferidos pelo hash).")
        dest = defense.create_backup(sb)
        console.print(f"[green]Backup criado em {dest}[/] (arquivos marcados como somente leitura).")
        console.print("[dim]Regra 3-2-1: 3 cópias, 2 mídias diferentes, 1 fora do local/offline.[/]")
    else:
        rep = defense.restore_backup(sb)
        if rep is None:
            console.print("[red]Nenhum backup encontrado.[/]")
        else:
            console.print(f"[green]{len(rep.restored)} arquivos restaurados[/] e verificados por SHA-256; "
                          f"{len(rep.removed_locked)} arquivos .bloqueado removidos.")
            if rep.missing:
                console.print(f"[yellow]Ausentes no backup:[/] {', '.join(rep.missing)}")
    _pause(auto)


def defense_canary(auto: bool = False) -> None:
    sb = _require_sandbox()
    if not sb:
        return
    if ransomware_sim.locked_files(sb):
        console.print("[yellow]Recupere os arquivos antes desta demonstração.[/]")
        return
    defense.create_canary(sb)
    console.print(Panel(
        f"Um arquivo-isca ([bold]{defense.CANARY_NAME}[/]) foi colocado na pasta.\n"
        "O nome começa com 000 para ser um dos primeiros a ser atingido.\n"
        "Um monitor observa o canário a cada 50 ms. Se ele mudar, o 'ataque' é interrompido.",
        title="[cyan]Defesa ativa com arquivo canário[/]",
    ))
    key = ransomware_sim.generate_key(sb)
    stop = threading.Event()
    monitor = defense.CanaryMonitor(sb, stop)
    monitor.start()
    t0 = time.time()
    report = ransomware_sim.encrypt_files(
        sb, key, delay=0.6, stop_event=stop,
        on_progress=lambda n, *_: console.print(f"  [red]criptografado:[/] {n}"),
    )
    monitor.stop()
    total = len(sb.load_manifest())
    if monitor.detected_at:
        console.print(f"[bold green]ALERTA: Canário alterado! Ataque interrompido após "
                      f"{monitor.detected_at - t0:.2f}s.[/]")
    console.print(f"Arquivos atingidos: [red]{len(report.encrypted)}[/] de {total}. "
                  f"Arquivos salvos: [green]{total - len(report.encrypted)}[/].")
    console.print("[dim]Recupere com a opção 'Recuperar com a chave'.[/]")
    _pause(auto)


def defense_readonly(auto: bool = False) -> None:
    sb = _require_sandbox()
    if not sb:
        return
    names = sorted(sb.load_manifest())
    if not names:
        return
    target = names[-1] if auto else Prompt.ask("Qual arquivo proteger?", choices=names, default=names[-1])
    defense.set_readonly(sb, target, True)
    console.print(f"[green]{target} agora é somente leitura.[/] Execute o ataque (opção 2) e veja o resultado.\n"
                  "[dim]Limitação: um ransomware com privilégios de administrador pode remover o atributo;\n"
                  "por isso a defesa real combina menor privilégio, controle de pastas (Windows\n"
                  "'Acesso controlado a pastas') e backups offline.[/]")
    _pause(auto)


def defense_clear_readonly(auto: bool = False) -> None:
    sb = _require_sandbox()
    if sb:
        defense.clear_readonly_all(sb)
        console.print("[green]Proteções somente leitura removidas.[/]")


# ===================================================================== tour guiado
def guided_tour() -> None:
    """Executa todo o laboratório sem interação (útil para aulas e CI)."""
    banner()
    if Sandbox.exists():
        defense.reset_sandbox(Sandbox.open())
    steps = [
        ("Preparar laboratório", prepare_lab),
        ("Backup preventivo", defense_backup),
        ("Baseline de integridade", defense_integrity),
        ("Proteger um arquivo (somente leitura)", defense_readonly),
        ("Ataque simulado", lambda auto: ransomware_attack(auto, delay=0.15)),
        ("Detecção por entropia", defense_entropy),
        ("Verificação de integridade", defense_integrity),
        ("Tentativa sem a chave", ransomware_wrong_key),
        ("Recuperação pelo backup", lambda auto: defense_backup_restore()),
        ("Remover somente leitura", defense_clear_readonly),
        ("Defesa ativa com canário", defense_canary),
        ("Recuperação com a chave", ransomware_recover),
        ("Simulador de keylogger", keylogger_demo),
        ("Estado final", lambda auto: show_status()),
    ]
    for i, (title, fn) in enumerate(steps, 1):
        console.rule(f"[bold]Passo {i}/{len(steps)} — {title}")
        fn(True)
    console.rule("[bold green]Tour concluído")


def defense_backup_restore() -> None:
    sb = Sandbox.open()
    rep = defense.restore_backup(sb)
    if rep:
        console.print(f"[green]{len(rep.restored)} arquivos restaurados do backup[/] e verificados por SHA-256.")


__all__ = ["SandboxViolation"]
