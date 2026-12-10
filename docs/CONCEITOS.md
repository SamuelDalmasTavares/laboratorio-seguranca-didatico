# Conceitos

## Tríade CIA

| Pilar | Ameaça principal neste laboratório |
|---|---|
| **C**onfidencialidade | Keylogger: rouba o que é digitado |
| **I**ntegridade | Ransomware: altera o conteúdo dos arquivos |
| **D**isponibilidade | Ransomware: torna os arquivos inacessíveis |

## Ransomware

Malware que **sequestra dados** (criptografando-os) e exige resgate pela chave.
Famílias modernas também praticam **dupla extorsão**: copiam os dados antes de cifrar e
ameaçam publicá-los.

**Ciclo típico de um ataque real** (o laboratório simula somente o passo 4, em arquivos fictícios):

1. **Acesso inicial** — phishing, RDP exposto, credenciais vazadas, falha não corrigida.
2. **Escalada e movimentação lateral** — obtenção de privilégios de administrador.
3. **Sabotagem da recuperação** — remoção de cópias de sombra e backups acessíveis.
4. **Criptografia** — cifra de arquivos, troca de extensão, nota de resgate.
5. **Extorsão** — pagamento em criptomoeda, prazos e ameaças.

Referência MITRE ATT&CK: **T1486 – Data Encrypted for Impact**, T1490 – Inhibit System Recovery.

### Por que Fernet?

[Fernet](https://cryptography.io/en/latest/fernet/) é uma receita de criptografia simétrica
autenticada da biblioteca `cryptography`:

- **AES-128 em modo CBC** para sigilo;
- **HMAC-SHA256** para autenticidade — uma chave errada ou um token adulterado gera `InvalidToken`;
- token em **base64url**, começando com `gAAAAA` (versão `0x80` + timestamp).

Essa assinatura é justamente uma das coisas que o módulo de defesa procura.
Ransomware real costuma usar AES/ChaCha20 para os arquivos e RSA/ECC para proteger a chave
simétrica, de modo que só o criminoso consegue liberá-la. No laboratório a chave fica
**visível** em `sandbox/chave_didatica.key`, de propósito.

### Entropia de Shannon

Mede a "imprevisibilidade" dos bytes, de 0 a 8 bits por byte:

```
H = - Σ p(b) · log2 p(b)
```

| Conteúdo | Entropia típica |
|---|---|
| Texto em português | 4 – 5 |
| Token Fernet (base64, 64 símbolos) | ≈ 6 |
| Cifra binária / arquivo comprimido | ≈ 8 |

Um aumento repentino de entropia em muitos arquivos é forte indício de criptografia em massa.
Cuidado: arquivos `.zip`, `.jpg` e `.mp4` também têm entropia alta, então a métrica deve ser
combinada com outras (velocidade de alteração, troca de extensão, canários).

## Keylogger

Programa ou dispositivo que **registra teclas** para roubar senhas, mensagens e dados pessoais.

| Tipo | Como funciona |
|---|---|
| Software (modo usuário) | Ganchos de teclado do sistema operacional ou leitura periódica do estado das teclas |
| Software (kernel) | Driver que intercepta o teclado em baixo nível |
| Navegador | Extensão ou script malicioso que lê formulários |
| Hardware | Adaptador entre o teclado e o computador |

Referência MITRE ATT&CK: **T1056.001 – Input Capture: Keylogging**.

**O simulador deste projeto não usa nenhum desses mecanismos.** Ele usa `input()`: o texto
só chega ao programa porque você o digitou no próprio terminal do laboratório. A visualização
"tecla por tecla" é reconstruída a partir da linha digitada, para fins didáticos.

### DLP (Data Loss Prevention)

O módulo procura padrões sensíveis (e-mail, CPF, cartão, telefone, "senha:") com expressões
regulares e os mascara. É a mesma lógica usada por ferramentas de DLP para impedir que dados
sensíveis vazem em logs, e-mails ou uploads.
