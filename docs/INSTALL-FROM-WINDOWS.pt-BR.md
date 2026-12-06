# Instalar o Security Ops OS a partir de um PC com Windows

> **Prévia experimental v1.14.1 r14:** não siga este procedimento com a
> imagem atual. Somente o modo live no QEMU foi testado. A instalação completa,
> o dual boot e o hardware físico ainda não foram validados. Não redimensione
> partições nem grave em discos existentes. Veja [como testar a prévia](../GET_THE_ISO.md).

## Referência para uma versão validada


*English: [INSTALL-FROM-WINDOWS.md](INSTALL-FROM-WINDOWS.md)*

Este guia é para quem usa Windows hoje. Você pode **manter o Windows** e
escolher entre Windows e Security Ops OS a cada inicialização, ou dedicar um
disco inteiro ao Security Ops OS.

Você precisa de:

- Um PC 64 bits com Windows 10 ou 11 em modo **UEFI**, em disco **GPT** (quase
  todo PC vendido desde 2013).
- Um pendrive de **16 GB ou mais**. Tudo nele será apagado.
- **64 GB ou mais** de espaço não alocado para instalar ao lado do Windows.
- Conexão de rede durante a instalação (o instalador baixa pacotes).
- Cerca de uma hora e, em notebook, o carregador conectado.

> **Faça backup dos seus arquivos antes.** O instalador nunca redimensiona,
> move nem formata partições do Windows, mas qualquer alteração em disco tem risco.

---

## Passo 1 — Baixar e conferir a ISO

1. Baixe a ISO e o valor SHA-256 indicados em [GET_THE_ISO.md](../GET_THE_ISO.md).
2. Execute a verificação somente leitura. Abra o **PowerShell como
   administrador** (Win+X → *Terminal (Admin)*), vá à pasta do download e rode:

   ```powershell
   cd $HOME\Downloads
   powershell -ExecutionPolicy Bypass -File .\SecurityOps-Check.ps1 `
     -Iso .\securityops-live.iso -Sha256 <sha256-publicado>
   ```

   O `SecurityOps-Check.ps1` está no código-fonte em `tools/windows/`. Ele
   apenas lê: informa checksum, modo UEFI, Secure Boot, BitLocker, Inicialização
   Rápida, tipo de disco e espaço não alocado, cada um com a correção indicada.

Não continue se o checksum não conferir.

## Passo 2 — Liberar espaço (para manter o Windows)

Pule este passo se for apagar um disco inteiro.

1. Pressione **Win+X → Gerenciamento de Disco**.
2. Clique com o botão direito em **C:** → **Diminuir Volume…**
3. Digite **71680** (MB, cerca de 70 GB) ou mais e clique em **Diminuir**.
4. Deixe o novo espaço **Não alocado**. Não crie nem formate partição ali; o
   instalador usa esse espaço sozinho.

Se o Windows permitir reduzir pouco, rode a *Limpeza de Disco*, desative a
hibernação (`powercfg /h off` em terminal de administrador) e tente de novo.

## Passo 3 — Preparar o Windows

- **BitLocker / Criptografia do dispositivo** (comum no Windows 11): salve sua
  chave de recuperação em <https://aka.ms/myrecoverykey> ou imprima-a. O Windows
  pode pedi-la uma vez depois que as entradas de boot mudarem. Opcionalmente,
  suspenda a proteção antes: `manage-bde -protectors -disable C: -RebootCount 2`.
- **Inicialização Rápida**: Painel de Controle → Opções de Energia → *Escolher a
  função dos botões de energia* → *Alterar configurações não disponíveis no
  momento* → desmarque *Ligar inicialização rápida*.

## Passo 4 — Gravar a ISO no pendrive

Use uma destas ferramentas gratuitas. Todas apagam o pendrive.

- **balenaEtcher** (mais simples): *Flash from file* → a ISO → *Select target* →
  seu pendrive → *Flash!*
- **Rufus**: selecione o pendrive e a ISO, clique em *INICIAR*; quando
  perguntado, escolha **Gravar no modo Imagem DD**.
- **Ventoy**: copie a ISO para um pendrive Ventoy existente.

## Passo 5 — Iniciar pelo pendrive

1. **Desative o Secure Boot.** Esta versão instala uma cadeia de boot não
   assinada, então o instalador se recusa a começar com o Secure Boot ativo.
   Abra o setup do firmware (geralmente **F2**, **Del**, **F10** ou **Esc** ao
   ligar, ou pelo Windows: *Configurações → Sistema → Recuperação →
   Inicialização avançada → Reiniciar agora → Solução de problemas →
   Configurações de Firmware UEFI*), coloque *Secure Boot* em **Disabled**
   (normalmente nas abas *Security* ou *Boot*), salve e saia.
2. Com o pendrive conectado, abra o **menu de boot** (normalmente **F12**,
   **F11**, **F9** ou **Esc**) e escolha a entrada que começa com **UEFI:** e
   mostra o nome do pendrive.
3. O usuário live é `securityops`. A senha é gerada a cada boot e aparece apenas
   no primeiro console de texto: pressione **Ctrl+Alt+F1** para lê-la e
   **Ctrl+Alt+F7** para voltar à tela de login.

## Passo 6 — Executar o instalador

Pressione **Super+Shift+I** (Super é a tecla Windows), ou abra um terminal
(Super+Enter) e digite `security-ops-install`. Use as **setas** para mover,
**Espaço** para selecionar, **Enter** para confirmar e **Tab** para os botões.

1. **Antes de começar** — uma lista avisa sobre bateria e rede quando
   necessário. Para Wi-Fi, rode `nmtui` num terminal antes.
2. **Teclado** — escolha o layout e digite o texto de verificação exatamente
   como mostrado, para que as senhas usem as teclas certas.
3. **Idioma, fuso horário, nome do computador e sua conta.** A senha precisa ter
   de 12 a 128 caracteres. O root permanece bloqueado; sua conta administra o
   sistema com `sudo`.
4. **Ambiente gráfico** — o padrão é o Sway.
5. **Como instalar**
   - *Install alongside Windows* (ao lado do Windows) lista apenas discos GPT
     com partição de sistema EFI e pelo menos 64 GB não alocados. As partições
     do Windows nunca são redimensionadas, movidas, retipadas nem formatadas: o
     instalador relê a tabela de partições depois da sua revisão e recusa se algo
     mudou, cria uma partição no espaço livre e compara o início, o tamanho,
     o tipo e o identificador GPT de cada partição com a tabela original. O carregador de boot é
     adicionado ao lado do Gerenciador de Boot do Windows, na partição EFI
     existente, em `EFI/SecurityOps`.
   - *Erase a whole disk* (apagar o disco inteiro) apaga tudo no disco
     escolhido. Se houver Windows nele, aparece um aviso extra.

   O pendrive usado no boot nunca é oferecido.
6. **Criptografia** — recomendada. A frase-senha precisa ter de 20 a 254
   caracteres. O primeiro pedido de desbloqueio aparece antes do seu layout de
   teclado carregar, então o instalador muda para o layout US enquanto você digita.
7. **Sistema de arquivos** — mantenha **ext4**, a menos que precise de Btrfs ou XFS.
8. **Revisão**, depois digite **INSTALL** (ao lado) ou **ERASE** (disco inteiro)
   em maiúsculas. Nada é gravado antes disso.

A instalação baixa e configura o sistema; pode levar de 20 minutos a mais de
uma hora, conforme a conexão.

## Passo 7 — Primeira inicialização

Retire o pendrive e reinicie. Um menu oferece **Security Ops OS** e **Windows**.

- **Instalação criptografada:** o GRUB pede a frase-senha LUKS (layout US)
  *antes* de mostrar esse menu. Para iniciar o Windows sem digitá-la, use o menu
  de boot do firmware (F12/F11/F9/Esc) e escolha *Windows Boot Manager*.
- **O PC vai direto para o Windows?** Abra o menu de boot do firmware e escolha
  **SecurityOps**, ou coloque-o no topo da ordem de boot no setup do firmware.
- **O Windows pediu a chave de recuperação do BitLocker?** Digite a chave salva
  no Passo 3. Quando o Windows iniciar normalmente, reative a proteção se a suspendeu:
  `manage-bde -protectors -enable C:`.

### Relógio

O Windows guarda a hora local no relógio do hardware; o Security Ops OS guarda
UTC. Ao alternar entre sistemas, o relógio pode parecer deslocado até sincronizar
pela rede. Para o Windows também usar UTC, rode em terminal de administrador e
reinicie:

```bat
reg add "HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation" /v RealTimeIsUniversal /t REG_DWORD /d 1 /f
```

## Remover o Security Ops OS depois

Estes passos se aplicam à instalação ao lado do Windows. Faça backup dos
arquivos que deseja guardar e tenha a chave de recuperação do BitLocker à mão.

1. No Security Ops OS instalado, execute
   `lsblk -o NAME,TYPE,SIZE,PARTLABEL,PARTUUID,MOUNTPOINTS`. Localize na árvore
   o dispositivo montado em `/`. Anote o tamanho e o **PARTUUID** da partição
   `securityops-root` que contém esse sistema. Com criptografia, o dispositivo
   montado em `/` aparece abaixo dessa partição.
2. Selecione **Windows Boot Manager** no menu do firmware e confirme que o
   Windows inicia. Abra o PowerShell como administrador e execute o comando
   de consulta abaixo. Compare o PARTUUID anotado com **Guid** e confira o
   tamanho. Use **DiskNumber** e **PartitionNumber** desta sessão para localizar
   a partição exata. Pare se não houver uma correspondência única.
   [Identificadores de partição no Windows](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/msft-partition)

   ```powershell
   Get-Partition | Sort-Object DiskNumber, Offset |
     Format-List DiskNumber, PartitionNumber, Guid, Size, Offset
   ```

3. No **Gerenciamento de Disco**, exclua apenas a partição do Security Ops
   que você identificou. Preserve as partições EFI, reservada da Microsoft e
   de recuperação do Windows. Estenda C: somente se o espaço liberado estiver
   imediatamente à direita de C: no mesmo disco.
   [Guia da Microsoft para estender um volume](https://learn.microsoft.com/pt-br/windows-server/storage/disk-management/extend-a-basic-volume)
4. Coloque **Windows Boot Manager** em primeiro lugar na ordem de boot do
   firmware. A entrada antiga do SecurityOps e os arquivos EFI podem permanecer.

## Limites conhecidos

- Apenas UEFI e GPT; um Windows instalado em BIOS legado (CSM) ou MBR não pode
  ter dual boot.
- O Secure Boot precisa ficar desativado: a cadeia de boot não é assinada pela
  Microsoft.
- O instalador não reduz o Windows; o Gerenciamento de Disco do Windows faz isso
  (Passo 2).
