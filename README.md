# Laboratório Didático de Segurança

Laboratório em Python, **exclusivamente educacional e defensivo**, que mostra de forma visual
(no terminal) como funcionam **ransomware** e **keyloggers** e, principalmente, **como detectá-los,
preveni-los e se recuperar** deles.

> **Aviso:** Este projeto **não é malware**. Ele não se espalha, não se oculta, não persiste, não captura o
> teclado do sistema e não envia dados pela rede. Tudo acontece em uma pasta própria (`sandbox/`)
> e apenas com arquivos fictícios criados pelo próprio laboratório. Veja
> [docs/SEGURANCA_DO_LAB.md](docs/SEGURANCA_DO_LAB.md).

## O que você vai ver

| Módulo | Demonstração |
|---|---|
| **Ransomware (simulado)** | Cria arquivos fictícios, criptografa-os com **Fernet**, mostra o "antes e depois" e a entropia de cada arquivo, deixa um aviso educacional no lugar da nota de resgate e recupera tudo com a chave, conferindo o SHA-256. |
| **Keylogger (simulado)** | Você digita **voluntariamente** no terminal (após aceitar um termo) e vê, tecla por tecla, o que um atacante veria. Dados sensíveis (e-mail, CPF, cartão, senha) são detectados e mascarados. |
| **Detecção** | Entropia de Shannon, assinatura do formato Fernet, extensão suspeita, monitoramento de integridade (baseline de hashes) e **arquivo canário com monitor em tempo real** que interrompe o "ataque". |
| **Prevenção** | Atributo somente leitura (menor privilégio), backups versionados e imutáveis, boas práticas contra keyloggers (MFA, passkeys, gerenciador de senhas…). |
| **Recuperação** | Recuperação com a chave, tentativa com chave errada (falha autenticada) e restauração de backup após "perda" da chave. |

## Requisitos

- Windows 10/11 (também funciona em Linux/macOS)
- Python **3.10+** — baixe em <https://www.python.org/downloads/> e marque **"Add python.exe to PATH"** na instalação

## Instalação (Windows / PowerShell)

```powershell
git clone https://github.com/SamuelDalmasTavares/laboratorio-seguranca-didatico.git
cd laboratorio-seguranca-didatico
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

> Se o PowerShell bloquear a ativação do venv, rode uma vez:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

## Uso

```powershell
python main.py          # menu interativo
python main.py --tour   # demonstração completa automática (ótima para aulas)
```

### Roteiro sugerido de aula

1. **1** – Preparar laboratório
2. **8 → 1** – Criar backup &nbsp;·&nbsp; **7** – Criar baseline de integridade
3. **2** – Simular ataque de ransomware
4. **6** – Detecção por entropia &nbsp;·&nbsp; **7** – Verificar integridade (alerta de alteração em massa)
5. **4** – Tentar recuperar sem a chave (e simular a perda da chave)
6. **8 → 2** – Restaurar do backup
7. **9** – Canário + monitor: o ataque é interrompido no primeiro arquivo → **3** para recuperar
8. **10** – Proteger um arquivo como somente leitura e repetir o ataque
9. **5** – Simulador de keylogger
10. **13** – Resetar laboratório

## Estrutura

```
├── main.py                 # menu e modo --tour
├── lab/
│   ├── sandbox.py          # guarda de segurança: todo acesso a arquivo passa por aqui
│   ├── ransomware_sim.py   # criptografia/recuperação didática com Fernet
│   ├── keylogger_sim.py    # simulador com input() + detecção/mascaramento de dados sensíveis
│   ├── defense.py          # entropia, integridade, canário, somente leitura, backup
│   └── demos.py            # interface visual (Rich)
├── tests/test_lab.py       # testes automatizados (pytest)
├── docs/
│   ├── CONCEITOS.md        # teoria: ransomware, keylogger, criptografia, MITRE ATT&CK
│   ├── DEFESA.md           # detecção, prevenção e resposta a incidentes
│   └── SEGURANCA_DO_LAB.md # garantias de segurança e uso ético
├── requirements.txt
└── requirements-dev.txt
```

A pasta `sandbox/` é criada na primeira execução e está no `.gitignore`.

## Testes

```powershell
pip install -r requirements-dev.txt
pytest -v
```

O workflow em `.github/workflows/tests.yml` roda os testes e o `--tour` no Windows a cada push.

## Documentação

- [Conceitos](docs/CONCEITOS.md)
- [Defesa](docs/DEFESA.md)
- [Segurança e ética do laboratório](docs/SEGURANCA_DO_LAB.md)

## Aviso legal

Projeto destinado a ensino, treinamento e pesquisa defensiva. Criar, distribuir ou usar
malware contra sistemas de terceiros é crime (no Brasil, Lei 12.737/2012 e art. 154-A do Código
Penal). Os autores não se responsabilizam por usos indevidos. Licença [MIT](LICENSE).
