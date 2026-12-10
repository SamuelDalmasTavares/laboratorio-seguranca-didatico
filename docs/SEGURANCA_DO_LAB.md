# Segurança e ética do laboratório

## Garantias implementadas no código

| Garantia | Como é garantida |
|---|---|
| Atua só dentro do projeto | `Sandbox.check()` resolve o caminho e recusa tudo fora de `sandbox/` |
| Só em pasta do laboratório | A pasta precisa conter `LAB_SANDBOX.txt`; uma pasta não vazia sem esse marcador é recusada |
| Só em arquivos fictícios | O simulador só cifra arquivos listados em `manifesto.json`, criados pelo próprio laboratório |
| Sem links simbólicos | Links são recusados, para que nenhum caminho "aponte" para fora |
| Sem arquivos grandes | Limite de 256 KB por arquivo |
| Chave sempre disponível | A chave é salva em texto claro em `sandbox/chave_didatica.key` |
| Recuperação garantida | Além da chave, há backups e verificação por SHA-256 |
| Sem captura de teclado | O keylogger usa `input()` no terminal, após consentimento explícito |
| Sem rede | Nenhum módulo importa bibliotecas de rede ou envia dados |
| Sem furtividade | Nada é ocultado, renomeado para parecer legítimo, ou executado em segundo plano |
| Sem persistência | Nada é instalado na inicialização, agendador de tarefas ou registro |

Os testes em `tests/test_lab.py` verificam várias dessas garantias (caminhos fora do sandbox,
path traversal, pasta estranha não vazia, arquivos fora do manifesto).

## Funcionalidades deliberadamente substituídas

| Comportamento real | Substituição didática |
|---|---|
| Varredura de discos e da rede | Lista fixa de arquivos fictícios no manifesto |
| Chave protegida pelo atacante (RSA) | Chave visível; "perda da chave" simulada apagando o arquivo |
| Remoção de cópias de sombra | Apenas explicada na documentação |
| Nota de resgate | Aviso educacional com orientações de resposta a incidentes |
| Hook global de teclado | `input()` voluntário no terminal |
| Exfiltração do log | Log salvo localmente, mascarado, só se o usuário pedir |
| Resposta de EDR (matar processo) | `threading.Event` que o simulador respeita |

## Antivírus

Por não conter técnicas maliciosas, o projeto normalmente não é sinalizado. Mesmo assim,
alguns antivírus podem desconfiar de código que criptografa e renomeia arquivos. **Não
desative o antivírus**: se houver alerta, rode o laboratório em uma máquina virtual de estudo.

## Uso ético

- Use apenas em máquinas suas ou em ambiente de aula autorizado.
- Não adapte este código para atuar fora do sandbox ou em sistemas de terceiros.
- No keylogger, digite apenas dados inventados.
- Contribuições que adicionem propagação, ocultação, persistência, captura real de teclado ou
  exfiltração **não serão aceitas**.
