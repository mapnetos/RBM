# Especificação Técnica de Protocolos RouterOS (API 8728, MNDP 5678, MAC-Telnet EC-SRP5 20561 e CLI) — NetAdmin RB Pro (`API_ROUTEROS.md`)

Este documento é a referência técnica de protocolos de rede e automação implementados no **NetAdmin RB Pro (v5.1.0)** para comunicação 100% real com equipamentos **MikroTik RouterBoard (RouterOS v6 e v7)**, incluindo VPN Corporativa Lansoft (OpenVPN com certificado e WireGuard), telemetria de recursos do equipamento e geração do pacote de **provisionamento offline** (`.rsc` + instruções).

---

## 1. Protocolo Binário MikroTik RouterOS API (Portas 8728 TCP / 8729 TLS)

Implementado em [backend/routeros_api_client.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_api_client.js), o protocolo binário da API RouterOS transmite *sentences* compostas por *words* codificadas por prefixo de comprimento seguidas de um byte nulo (`0x00`) ao final da sentença.

### 1.1. Codificação de Comprimento de Palavra (Word Length Encoding)
| Comprimento da Palavra (Bytes) | Bytes de Prefixo | Formato Binário (Big-Endian) |
| :--- | :---: | :--- |
| `0` a `127` (`< 0x80`) | 1 byte | `len` |
| `128` a `16383` (`< 0x4000`) | 2 bytes | `len \| 0x8000` |
| `16384` a `2097151` (`< 0x200000`) | 3 bytes | `len \| 0xC00000` |
| `2097152` a `268435455` (`< 0x10000000`) | 4 bytes | `len \| 0xE0000000` |
| `>= 0x10000000` | 5 bytes | `0xF0` + 4 bytes de `len` |

### 1.2. Autenticação Dual (RouterOS v6.43+ / v7 e Legado < 6.43)
1. O cliente envia a sentença inicial:
   ```text
   /login
   =name=admin
   =password=<senha>
   ```
2. **RouterOS v6.43+ (incluindo 6.48.6) e RouterOS v7**: Valida em 1 etapa e responde `!done`.
3. **RouterOS Legado (< 6.43)**: Responde `!done` com atributo `=ret=<32_hex_chars>`. O cliente calcula:
   $$\text{response} = \text{"00"} \parallel \text{MD5}(\text{0x00} \parallel \text{password} \parallel \text{hexDecode}(\text{ret}))$$
   e envia `/login =name=admin =response=<response>`.

---

## 2. Protocolo Camada 2 MNDP (MikroTik Neighbor Discovery Protocol — UDP 5678)

Implementado em [backend/routeros_mactelnet_mndp.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_mactelnet_mndp.js), permite descobrir qualquer RouterBoard conectada ao cabo Ethernet mesmo quando ela foi **resetada e possui IP `0.0.0.0`**.

- **Sonda de Descoberta (Probe)**: Envio de pacote UDP de 4 bytes `0x00, 0x00, 0x00, 0x00` para `255.255.255.255:5678` (e para o broadcast direcionado de cada placa de rede local).
- **Estrutura de Resposta MNDP**:
  - Bytes `0..3`: Cabeçalho de 4 bytes (`version/ttl` + `sequence number`).
  - Bytes `4..N`: Sequência de registros **TLV (`Type` uint16 BE, `Length` uint16 BE, `Value`)**:

| TLV Type | Campo MNDP | Formato | Uso no NetAdmin RB Pro |
| :---: | :--- | :--- | :--- |
| `1` (`0x0001`) | `MAC-Address` | 6 bytes binários | Identifica o MAC exato da porta física onde o cabo está conectado |
| `5` (`0x0005`) | `Identity` | String UTF-8 | Exibe o `/system identity` atual da RB |
| `7` (`0x0007`) | `Version` | String UTF-8 | Versão do RouterOS (ex: `6.48.6 (long-term)`) |
| `8` (`0x0008`) | `Platform` | String UTF-8 | Plataforma (`MikroTik`) |
| `10` (`0x000A`) | `Uptime` | 4 bytes `uint32 LE` | Tempo de atividade em segundos |
| `12` (`0x000C`) | `Board-Name` | String UTF-8 | Modelo físico do hardware (ex: `RB3011UiAS`) |
| `16` (`0x0010`) | `Interface-Name` | String UTF-8 | Nome exato da porta da RB conectada ao cabo (ex: `ether9`) |
| `17` (`0x0011`) | `IPv4-Address` | 4 bytes binários | IP atual da interface (ausente ou `0.0.0.0` quando a RB está resetada) |

---

## 3. Protocolo Camada 2 MikroTik MAC-Telnet (UDP 20561) & Criptografia EC-SRP5 (`mtwei`)

Implementado em [backend/routeros_mactelnet_mndp.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_mactelnet_mndp.js), permite abrir uma sessão de terminal Camada 2 diretamente pelo Endereço MAC da RouterBoard quando ela está sem IP (`0.0.0.0`), configurar o IP de bootstrap na interface reportada pelo MNDP e habilitar a porta `8728`.

### 3.1. Cabeçalho de 22 Bytes do Pacote MAC-Telnet
| Bytes | Campo (Cliente → Servidor) | Campo (Servidor → Cliente) | Descrição |
| :---: | :--- | :--- | :--- |
| `0` | `Version = 1` (`0x01`) | `Version = 1` (`0x01`) | Versão do protocolo MAC-Telnet |
| `1` | `Packet Type` (`PTYPE`) | `Packet Type` (`PTYPE`) | `0=START`, `1=DATA`, `2=ACK`, `4=PING`, `5=PONG`, `255=END` |
| `2..7` | `Source MAC` (6B Cliente) | `Source MAC` (6B RB) | MAC de quem transmitiu o quadro |
| `8..13` | `Destination MAC` (6B RB) | `Destination MAC` (6B Cliente) | MAC do destinatário |
| `14..15` | `Session ID` (`uint16 BE`) | `Client Type` (`0x0015`) | **Invertido pela RB na resposta!** |
| `16..17` | `Client Type` (`0x0015`) | `Session ID` (`uint16 BE`) | **A RB devolve o `Session ID` nos bytes `16..17`!** |
| `18..21` | `Byte Counter` (`uint32 BE`) | `Byte Counter` (`uint32 BE`) | Contador cumulativo de bytes de payload `DATA` |

### 3.2. Handshake Criptográfico EC-SRP5 (Weierstrass Curve25519 / `mtwei`) para RouterOS 6.43+ e v7
A partir do RouterOS 6.43 (incluindo `6.48.6` e `v7`), o servidor MAC-Telnet utiliza **EC-SRP5** sobre a forma curta de Weierstrass da Curve25519 ($y^2 \equiv x^3 + a x + b \pmod p$, onde $p = 2^{255}-19$):

1. **Início da Autenticação (`CPTYPE_BEGIN_AUTH = 0` + `CPTYPE_PASSSALT = 1`)**:
   - O cliente gera sua chave privada de 32 bytes *clamped* e calcula o ponto público na curva Weierstrass, convertendo a coordenada $x$ para Montgomery ($x_M = (x_W + \text{W2M}) \bmod p$) em 32 bytes + 1 byte de paridade de $y$ (`33 bytes`).
   - Envia `CPTYPE_BEGIN_AUTH` (0 bytes) concatenado com `CPTYPE_PASSSALT` contendo `cleanUsername + "\x00" + clientPublicKey33Bytes`.
2. **Desafio do Servidor (`CPTYPE_PASSSALT = 1`, 49 bytes)**:
   - A RouterBoard responde com 49 bytes: `serverPublicKey33Bytes` (`0..32`) + `passSalt16Bytes` (`33..48`).
3. **Cálculo do Validador e Segredo Compartilhado (`mtweiId`, `mtweiTangle`, `mtweiDoCrypto`)**:
   - $\text{validator} = \text{SHA256}(\text{salt}_{16} \parallel \text{SHA256}(\text{username} \parallel \text{":"} \parallel \text{password}))$
   - Executa o *entanglement* (`mtweiTangle`) do ponto público do servidor com o `validator` via Elligator/hash-to-curve iterativo e multiplica pelo escalar combinado $v \cdot h + \text{privkey} \pmod{\text{order}}$, gerando o `hashsum` final de **32 bytes**.
4. **Envio de Credenciais e Ativação Instantânea do Prompt (`admin+ct200w`)**:
   - O cliente envia `CPTYPE_PASSWORD` (32 bytes `hashsum`) + `CPTYPE_USERNAME` (`"admin+ct200w"`) + `CPTYPE_TERM_TYPE` (`"dumb"`).
   - O modificador `+ct200w` instrui o RouterOS a suprimir cores ANSI e pular a sondagem de terminal VT100 (`\x1BZ`), entregando o prompt `[admin@RouterOS] >` imediatamente após `CPTYPE_END_AUTH (9)`.

---

## 4. Motor da Central de Automação, Posição de Firewall e Garantia `Read-After-Write`

Implementado em [backend/routeros_automation_engine.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_automation_engine.js):

1. **Interpolação de Variáveis (`{{variavel}}`)**:
   - Todo passo marcado como **"Necessário Input"** tem seus placeholders `{{vlan_id}}`, `{{vlan_name}}`, `{{interface_ip}}`, `{{pool_range}}`, `{{network_cidr}}`, `{{gateway_ip}}`, `{{dns_servers}}`, `{{fw_position}}`, etc. substituídos pelos valores informados pelo engenheiro no modal de execução.
2. **Upsert Idempotente via API Binária**:
   - Converte linhas CLI (ex: `/interface vlan add name=vlan10 vlan-id=10 interface=Bridge_LAN`) em sentenças binárias (`/interface/vlan/add` ou `/interface/vlan/set`). Se um registro com a mesma chave única (`name`, `address`+`interface`, ou `comment`) já existir na RB, atualiza-o via `/set` em vez de falhar por duplicidade.
3. **Posicionamento Exato de Regras de Firewall (`1, 2, 3...`, `TOP`, `BOTTOM`)**:
   - Para `/ip/firewall/filter`, `/ip/firewall/nat` e `/ip/firewall/mangle`, consulta as regras estáticas existentes (`dynamic !== 'true'`) e executa:
     ```text
     /ip/firewall/<tabela>/move
     =numbers=<id_da_regra_criada>
     =destination=<id_da_regra_na_posicao_alvo>
     ```
4. **Garantia Pós-Execução (`Read-After-Write Verification`)**:
   - Após cada comando, o motor executa `/<menu>/print` na RB real, localiza o registro pelo `.id` retornado (ou pelos atributos únicos), verifica se todos os parâmetros batem com o solicitado e calcula a posição real `#N` da regra no Firewall. Se o registro não for confirmado na leitura da RB, lança erro explícito de garantia e interrompe a rotina.

---

## 5. Endpoints HTTP Locais (`server.js`)

| Método & Rota | Descrição Técnica |
| :--- | :--- |
| `GET /api/health` | Status do servidor Node.js, conexão com `data/rbm.sqlite` e caminho de `data/senhas_provisionadas.txt`. |
| `GET /api/db` e `POST /api/db` | Leitura e gravação transacional ACID do estado completo (equipamentos, comandos, rotinas, cofre e logs). |
| `POST /api/offline/export` | **Provisionamento Offline (v4.8.0)**: salva em `data/scripts/` a cópia física do script `.rsc` e do arquivo de instruções `.md` gerados no navegador para execução manual, retornando `savedRscPath` e `savedInstructionsPath`. |
| `POST /api/vpn/certificates/upload` | **Certificado VPN OpenVPN (v4.9.0)**: recebe `{ alias, fileName, contentBase64 }` e grava o arquivo em `data/certificados/<EMPRESA/ALIAS>/<arquivo>` (limite 2 MB; extensões `.crt,.pem,.key,.cer,.ovpn,.p12,.pfx`). |
| `GET /api/vpn/certificates/file?folder=<ALIAS>&fileName=<arquivo>` | Faz download do certificado armazenado na pasta do equipamento (usado pelo modal de provisionamento offline/instruções). |
| `GET /api/content-filter/sources` | Lista as fontes open-source de filtro de conteúdo com contagem em cache, licença, última sincronização e último erro. |
| `POST /api/content-filter/sync` | Baixa e processa as blocklists selecionadas (hosts/adblock/plain domains) gravando cache em `data/content_filter/`. |
| `POST /api/content-filter/export` | Gera script `.rsc` (ativação ou remoção `RBM_CF`) com os domínios combinados até o limite e salva em `data/scripts/filtro_conteudo_<alias>.rsc`. |
| `POST /api/content-filter/apply` | Aplica/remove o filtro DNS na RB via API Binária: remove `/ip dns static` com comentário `RBM_CF`, garante `allow-remote-requests=yes` e adiciona `name=<dominio> address=0.0.0.0 comment=RBM_CF`; retorna contagem aplicada/verificada. |
| `POST /api/credentials-txt` | Grava fisicamente as senhas geradas (`admin` e `Lansoft`) em `data/senhas_provisionadas.txt` e na tabela `credentials_vault` **antes** do envio à RB. |
| `POST /api/routeros/discover` | Varre simultaneamente a rede via **MNDP Camada 2 (`UDP 5678`)**, tabela ARP (`arp -a`) e portas TCP `8728`/`8291`/`80` (descobrindo inclusive RBs resetadas `0.0.0.0`). |
| `POST /api/routeros/diagnose` | Testa portas TCP, realiza Bootstrap Camada 2 via MAC-Telnet se a RB estiver sem IP (`0.0.0.0`), autentica na API `8728` e extrai identidade, versão, modelo, serial, CPU, frequência, memória total/livre e storage total/livre (usados nos cards de telemetria do Device Overview). |
| `POST /api/routeros/mac-bootstrap` | Executa explicitamente o Bootstrap Camada 2 via **MAC-Telnet EC-SRP5 (`UDP 20561`)** em uma RB resetada para atribuir IP e habilitar a API `8728`. |
| `POST /api/routeros/connect` | Valida sessão de gerência na RB real (por IP ou via Bootstrap MAC) e opcionalmente abre o WinBox nativo. |
| `POST /api/routeros/winbox` | Inicia `winbox64.exe` / `winbox.exe` diretamente via `child_process.execFile` passando IP ou MAC Address, usuário e senha. |
| `POST /api/routeros/exec` | Executa comandos interativos do Console Direto via API `8728` (com fallback por MAC). |
| `POST /api/routeros/audit` | Extrai as 18 árvores de configuração em tempo real da RB física para o relatório *Compare & Sync*. |
| `POST /api/routeros/provision-stage` | Executa uma etapa oficial (`1` a `8`) na RB física. **Multiplexa `subAction`** (v4.6.0): `DELTA_PREVIEW` (retorna `deltaItems` com `isNewOrModified`), `SELECTIVE_APPLY` (aplica `selectedItemIds` com Read-After-Write) e `VERIFY_STAGE` (valida etapa após reconexão). Sem `subAction`, executa a etapa `stepNumber` (Cenários 1 e 2) e salva cópia do `.rsc` em `data/scripts/`. |
| `POST /api/routeros/provision-delta-preview` | **Cenário 3 (Controle Incremental)**: Conecta na RB em produção, compara o estado real com o cadastro local e retorna a lista de itens com flag `isNewOrModified` (`true` apenas para o que é novo ou alterado). |
| `POST /api/routeros/provision-selective` | **Cenário 3 (Execução Seletiva)**: Aplica na RB física exclusivamente os itens novos/selecionados (`selectedItemIds` — ex: troca de provedor WAN, nova regra Firewall/NAT, nova VLAN/Bridge, nova rota ou VPN) com garantia `Read-After-Write` sem alterar senhas nem refazer o que já existe. |
| `POST /api/routeros/verify-stage` | **Validação & Continuidade Pós-Reconexão**: Verifica diretamente na RB física se uma etapa específica (`1` a `8`) já foi concluída com sucesso após uma oscilação de link/bridge, permitindo ao botão *"Validar Etapa na RB e Prosseguir"* retomar o fluxo com segurança. |
| `POST /api/routeros/automation/run-routine` | Executa uma rotina ou comando da **Central de Automação** com inputs dinâmicos, posicionamento de Firewall e Garantia `Read-After-Write` na RB. |

---

## 6. Referência Completa das 8 Etapas Oficiais de Provisionamento

### Etapa 1: Identidade e Segurança (`admin` e `Lansoft`)
- **Pré-requisito obrigatório**: Senhas salvas em `data/senhas_provisionadas.txt` e no SQLite antes do envio.
- **Comandos Binários Executados**:
  - `/system/identity/set =name=<ALIAS>`
  - `/user/set =.id=<id_admin> =password=<SENHA_ADMIN> =comment=Administrador Padrao Provisionado`
  - `/user/add =name=Lansoft =group=full =password=<SENHA_LANSOFT> =comment=Usuario Corporativo Lansoft` (ou `/user/set` se já existir)
  - **Leitura de Garantia**: `/system/identity/print` e `/user/print`.

### Etapa 2: Nomenclatura Física das Interfaces
- **Comandos Binários Executados**:
  - `/interface/ethernet/set` renomeando `ether1` → `ether1-WAN1`, `ether2` → `ether2-WAN2`, `ether3` → `ether3-LAN`, `ether4` → `ether4-LAN`, `ether5` → `ether5-LAN`.

### Etapa 3: Camada 2 — Interfaces Bridge Dinâmicas, Portas Associadas (`3,4,5`) e VLANs Flexíveis (`parentInterface`)
- **Comandos Binários Executados**:
  - Processa todas as interfaces `type: 'bridge'` configuradas em `equipment.networkInterfaces` (ex: `Bridge_LAN`): cria ou renomeia a bridge padrão (`/interface/bridge/add` ou `/set`), fixando `=auto-mac=no` e `=admin-mac=<mac_porta_ativa>` caso o cabo esteja conectado em uma das portas da bridge, e migrando eventual IP de bootstrap da porta física para a Bridge.
  - Converte a lista de portas informada na Bridge (ex: `3,4,5` → `ether3-LAN`, `ether4-LAN`, `ether5-LAN`), remove `ether1-WAN1` e `ether2-WAN2` da bridge e vincula as portas configuradas em `/interface/bridge/port`.
  - Processa todas as interfaces `type: 'vlan'` configuradas em `equipment.networkInterfaces`: cria/atualiza em `/interface/vlan` cada VLAN com seu `vlan-id` personalizado (ex: `15`, `10`, `30`, `50`) e sua interface/porta de saída configurada em `parentInterface` (podendo sair por `Bridge_LAN` ou diretamente por uma porta física como `ether3-LAN`, `ether4`, `sfp1`, etc.).

### Etapa 4: Camada 3 — Endereçamento IP Lógico Dinâmico (Bridges & VLANs)
- **Comandos Binários Executados**:
  - Configura em `/ip/address` o IP/CIDR definido para cada Bridge (ex: `192.168.1.1/24`) e para cada VLAN cadastrada em `networkInterfaces` (ex: `10.0.10.1/23`, `10.10.10.1/24`), preservando o IP de gerência da sessão ativa até o término das 8 etapas.

### Etapa 5: Links de Internet (WAN Principal & Backup), DNS Customizável e Rotas Estáticas Extras
- **Comandos Binários Executados**:
  - Configura WAN 1 (`ether1-WAN1` via `/interface/pppoe-client`, `/ip/dhcp-client` ou `/ip/address` + `/ip/route`) com **distância 1** e rota padrão marcada com **`comment=LinkPrincipal`**.
  - Configura WAN 2 (`ether2-WAN2` via `/ip/dhcp-client`, PPPoE ou IP Fixo) com **distância 2** (backup).
  - Configura `/ip/dns/set =servers=<dnsServers> =allow-remote-requests=yes` usando os servidores DNS definidos na Seção 5 do equipamento (padrão `8.8.8.8,1.1.1.1`).
  - Aplica todas as **Rotas Estáticas Adicionais (`equipment.staticRoutes`)** em `/ip/route/add` ou `/set`.

### Etapa 6: Interface Lists, Regras Declarativas de Firewall/NAT/Mangle (Com Posicionamento) e Rotinas Vinculadas
- **Comandos Binários Executados**:
  - Cria listas `WAN` e `LAN` em `/interface/list` e popula `/interface/list/member` (`WAN`: `pppoe-wan1`, `ether1-WAN1`, `ether2-WAN2`; `LAN`: todas as Bridges configuradas, todas as VLANs de `networkInterfaces` e portas locais `ether3..ether10`).
  - Processa todas as regras configuradas na **Seção 4 (`equipment.firewallRules`)** para `/ip/firewall/filter`, `/ip/firewall/nat` e `/ip/firewall/mangle` (incluindo predefinições como NAT Masquerade, Anti-DNS Amplification UDP/TCP 53, liberação WinBox/API, isolamento entre VLANs, Port Forwarding `dst-nat` ou qualquer regra customizada), realizando Upsert Idempotente, movendo cada regra para a **posição solicitada (`1, 2, 3...`, `TOP` ou `BOTTOM`)** via `/ip/firewall/.../move` e validando a gravação via `Read-After-Write`.
  - Executa todas as **Rotinas da Central de Automação vinculadas ao equipamento (`equipment.attachedRoutines`)** interpolando os inputs (`{{variavel}}`) definidos na ficha da RB.

### Etapa 7: DHCP Servers Flexíveis por Interface (Pool Customizado `100-250`, `6-199` ou `-` Sem DHCP, e Lease Time Customizável)
- **Comandos Binários Executados**:
  - Para cada Bridge e cada VLAN de `networkInterfaces`:
    - Se o campo `pool` for **`-`** (ou `nenhum` / `sem dhcp`), **não cria** Pool nem Servidor DHCP para aquela interface (mantendo apenas o IP configurado na Etapa 4).
    - Se o campo `pool` contiver uma faixa (ex: `100-250`, `100 ao 250`, `6-199` ou faixa completa `192.168.1.100-192.168.1.250`), calcula o range dentro da sub-rede CIDR da interface, cria/atualiza o Pool em `/ip/pool`, configura a rede em `/ip/dhcp-server/network` e ativa o servidor em `/ip/dhcp-server` com o `lease-time` configurado na Seção 5 (`equipment.dhcpLeaseTime`).

### 6.1.1. Monetização WiFi — Hotspot/Vouchers e Filtro de Conteúdo DNS
- **Hotspot/Vouchers:** o script gerado por `js/wifi_monetization.js` cria/atualiza `/ip hotspot user profile` (`rate-limit`, `shared-users`) e `/ip hotspot user` (`password`, `profile`, `limit-uptime` em formato `XdHH:MM:SS`, `limit-bytes-total` em bytes, `comment="RBM_VOUCHER <lote> <codigo>"`). Opcionalmente cria `/ip hotspot profile` e `/ip hotspot` básico na Bridge principal. Pode ser baixado `.rsc` ou executado via API/CLI.
- **Filtro de Conteúdo:** usa `/ip dns set allow-remote-requests=yes` e entradas `/ip dns static add name="<dominio>" address=0.0.0.0 comment="RBM_CF"`, removendo antes `[find comment~"RBM_CF"]` com `:do { ... } on-error={}`. O script `.rsc` equivalente é salvo em `data/scripts/filtro_conteudo_<alias>.rsc`.

### 6.1. Provisionamento Offline — Script `.rsc` Importável e Instruções
- O script offline é gerado pelo mesmo compilador declarativo do cadastro ([js/routeros_generator.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/routeros_generator.js)) e replicado em um arquivo `.rsc` importável com `/import file-name=provisionamento_<alias>.rsc`.
- **Reset:** o comando `/system reset-configuration no-defaults=yes skip-backup=yes` é pré-requisito descrito nas instruções e no cabeçalho do arquivo, mas não é incluído como comando ativo no `.rsc` (evita reboot no meio da importação).
- **Sintaxe segura:** strings são escapadas (`\"`, `\\`, `\$`) e valores são normalizados; portas inexistentes são protegidas por `:if ([:len [/interface ... find ...]] > 0)`.
- **Posição de Firewall:** as regras de `filter`, `nat` e `mangle` são emitidas na ordem final exata correspondente às posições cadastradas (`TOP`, `1..N`, `BOTTOM`), inclusive regras originadas de rotinas vinculadas.
- **Instruções:** o arquivo `instrucoes_provisionamento_<alias>.md` contém credenciais, resumo da configuração, backup preventivo, reset, conexão MAC via WinBox, envio por Files, importação, validação e solução de problemas.
- **Cofre:** as credenciais `admin` e `Lansoft` são registradas no TXT/SQLite/log antes da exportação, preservando a regra crítica de segurança.

### Etapa 8: Failover Automático (Netwatch Customizável), VPN Corporativa Lansoft (OpenVPN/WireGuard) e Backup Final
- **Comandos Binários Executados**:
  - **OpenVPN (`vpnConfig.type = openvpn`):** envia o certificado da pasta `data/certificados/<EMPRESA/ALIAS>/` para `Files` da RB via API, executa `/certificate import file-name=<arquivo> [passphrase=...]`, garante o nome do certificado (ex.: `fbclientes-cert`) e cria/atualiza `/interface/ovpn-client` com `connect-to` (padrão `187.49.176.134`, livre para DNS `vpn.lansoft.com.br`), `port=1195`, `mode=ip`, `user=ary`, `password`, `profile=default`, `certificate=fbclientes-cert`, `verify-server-certificate=no`, `auth=sha1`, `cipher=aes256`, `use-peer-dns=yes`, `add-default-route=no`.
  - **WireGuard (`vpnConfig.type = wireguard`, RouterOS v7):** cria/atualiza `/interface/wireguard` (`private-key`, `listen-port` opcional), `/ip address` da interface (`wgAddress`) e `/interface/wireguard/peers` (`public-key`, `preshared-key` opcional, `endpoint-address`, `endpoint-port`, `allowed-address`, `persistent-keepalive`).
  - Se `equipment.netwatchConfig.enabled` estiver ativo, configura em `/tool/netwatch`: monitoramento contínuo do `host` configurado (padrão `8.8.8.8`), `interval` (padrão `00:00:10`) e `timeout` (padrão `1s`) com `down-script` e `up-script` para comutação da rota `LinkPrincipal`.
  - Executa `/system/backup/save =name=provisionamento_concluido`.
