# Defesa: detecção, prevenção e recuperação

## Detecção (demonstrada no laboratório)

| Técnica | Onde | Ideia |
|---|---|---|
| Entropia | `defense.scan_files` | Conteúdo cifrado parece aleatório |
| Assinatura de formato | `defense.scan_files` | Tokens Fernet começam com `gAAAAA` |
| Extensão suspeita | `defense.scan_files` | Arquivos renomeados para `.bloqueado` |
| Integridade (FIM) | `defense.create_baseline` / `check_integrity` | Hashes SHA-256 antes × depois; alerta se ≥ 50% mudar |
| Canário (honeyfile) | `defense.create_canary` / `CanaryMonitor` | Arquivo-isca; se mudar, interrompe o processo suspeito |

No mundo real, um **EDR** (Microsoft Defender for Endpoint, CrowdStrike, SentinelOne…) combina
esses sinais com o comportamento do processo (muitas escritas por segundo, remoção de cópias
de sombra com `vssadmin`, etc.) e responde matando o processo e isolando a máquina.

## Prevenção

- **Backups 3-2-1**: 3 cópias, 2 mídias, 1 offline/imutável. Teste a restauração regularmente.
- **Menor privilégio**: usuários sem administrador; o laboratório demonstra isso com o atributo
  somente leitura, que faz a sobrescrita falhar.
- **Acesso controlado a pastas** (Windows Security → Proteção contra vírus e ameaças →
  Proteção contra ransomware): só aplicativos confiáveis alteram pastas protegidas.
- **Atualizações** de sistema e aplicativos; **desativar RDP exposto** à internet.
- **Conscientização contra phishing** — principal porta de entrada.
- **Segmentação de rede** para limitar a propagação.

### Contra keyloggers

- **MFA** e **passkeys/FIDO2**: a senha capturada deixa de bastar (ou nem existe).
- **Gerenciador de senhas** com preenchimento automático: a senha não passa pelo teclado.
- **Antivírus/EDR** atualizado; revisar programas de inicialização (Gerenciador de Tarefas →
  Inicializar, ou Autoruns da Sysinternals).
- **Monitorar tráfego de saída**: keyloggers precisam enviar os dados para algum lugar.
- **Inspeção física** de portas USB e cabos de teclado em computadores compartilhados.

## Recuperação e resposta a incidentes

1. **Conter**: desconectar a máquina da rede; não desligar sem orientação (a memória pode ter evidências).
2. **Avaliar**: quais sistemas e dados foram afetados? Houve exfiltração?
3. **Erradicar**: identificar a porta de entrada e remover o acesso do atacante.
4. **Recuperar**: restaurar de backups limpos e verificados (o laboratório confere SHA-256).
5. **Aprender**: relatório pós-incidente e melhoria dos controles.

**Não pague o resgate.** Consulte o projeto [No More Ransom](https://www.nomoreransom.org/),
que reúne decifradores gratuitos para várias famílias, e notifique as autoridades
(no Brasil: delegacias de crimes cibernéticos e [CERT.br](https://www.cert.br/)). Se houver dados
pessoais envolvidos, avalie as obrigações de comunicação previstas na LGPD.
