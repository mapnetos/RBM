# Arquitetura de Software e Engenharia de Redes — NetAdmin RB Pro (`ARCHITECTURE.md`)

Este documento detalha a arquitetura completa do **NetAdmin RB Pro (v5.1.0)** desde sua concepção inicial até a implementação de produção 100% em hardware real MikroTik RouterOS (v6 & v7), cobrindo as camadas de **Frontend Modular (`js/`)**, **Backend de Protocolos Nativos (`backend/`)**, **Descoberta e Bootstrap Camada 2 por MAC (`MNDP + EC-SRP5 MAC-Telnet`)**, **Construtor Dinâmico de Interfaces (`networkInterfaces` — Bridges & VLANs Flexíveis)**, **Gerenciamento Declarativo Completo do Estado da RB (`firewallRules`, `attachedRoutines`, `staticRoutes`, `netwatchConfig`, `vpnConfig`, `portRenaming`)**, **Motor Incremental / Delta dos 3 Cenários de Operação**, **Resiliência Auto-Retry & Pausa Interativa com Validação de Etapa**, **Motor de Automação com Garantia Pós-Execução (`Read-After-Write Verification`)** e **Provisionamento Offline com Exportação de Script `.rsc` + Instruções Manuais**.

---

## 1. Diagrama Geral da Arquitetura em Duas Camadas

```mermaid
flowchart TD
    subgraph Frontend["Camada de Apresentação e Domínio (Browser - js/)"]
        UI["js/ui_components.js\n(Dashboard, Scanner LAN, Modais UX de Risco,\nCentral de Automação, Console, Auditoria)"]
        DB["js/database.js\n(Transações ACID, Cofre Pré-RB, Catálogo de\nComandos/Rotinas, IndexedDB + LocalStorage)"]
        GEN["js/routeros_generator.js\n(Compilador CLI RouterOS 8 Etapas +\nScript Boot run-after-reset)"]
        CONN["js/connection_engine.js\n(Orquestrador de Sessão Direta API/MAC,\nDiagnóstico, 8 Etapas e Rotinas)"]
        AUD["js/audit_engine.js\n(Comparador Inteligente Campo a Campo\nBase Local vs. RB Real)"]
    end

    subgraph Backend["Camada de Infraestrutura e Protocolos Nativos (Node.js - backend/)"]
        SRV["server.js\n(Gateway HTTP Local Zero-Dependências + Hot-Reload)"]
        STORE["backend/db_storage.js\n(SQLite Nativo node:sqlite + JSON Atômico +\ndata/senhas_provisionadas.txt)"]
        ROS_API["backend/routeros_api_client.js\n(Protocolo Binário MikroTik API TCP 8728 / TLS 8729 +\nFallback Automático para Bootstrap MAC)"]
        ROS_REST["backend/routeros_rest_client.js\n(Protocolo HTTP/HTTPS REST API RouterOS v7)"]
        NET_TOOLS["backend/routeros_ssh_winbox.js\n(Scanner Híbrido MNDP/ARP/OUI + Diagnóstico +\nLauncher WinBox Nativo)"]
        L2_MAC["backend/routeros_mactelnet_mndp.js\n(Descoberta Camada 2 MNDP UDP 5678 +\nCliente MAC-Telnet EC-SRP5 UDP 20561)"]
        REAL_AUD["backend/routeros_auditor.js\n(Extrator Real de 17 Árvores da RB)"]
        REAL_PROV["backend/routeros_provisioner.js\n(Executor Nativo das 8 Etapas via API 8728)"]
        AUTO_ENG["backend/routeros_automation_engine.js\n(Executor de Rotinas, Inputs {{var}}, Posição Firewall\ne Garantia Read-After-Write)"]
    end

    subgraph Hardware["Equipamento Físico MikroTik RouterBoard"]
        RB["RouterOS v6 / v7\n(TCP 8728 API • TLS 8729 • TCP 8291 WinBox • HTTP 80 REST\nUDP 5678 MNDP • UDP 20561 MAC-Telnet EC-SRP5)"]
    end

    UI --> DB
    UI --> CONN
    UI --> AUD
    CONN --> GEN
    CONN <--> SRV
    AUD <--> SRV
    DB <--> SRV
    SRV --> STORE
    SRV --> NET_TOOLS
    SRV --> REAL_AUD
    SRV --> REAL_PROV
    SRV --> AUTO_ENG
    SRV --> L2_MAC
    NET_TOOLS --> ROS_API
    NET_TOOLS --> ROS_REST
    NET_TOOLS --> L2_MAC
    REAL_AUD --> ROS_API
    REAL_PROV --> ROS_API
    AUTO_ENG --> ROS_API
    ROS_API --> L2_MAC
    ROS_API <==>|Socket Binário TCP 8728 / TLS 8729| RB
    ROS_REST <==>|HTTP/HTTPS /rest/*| RB
    L2_MAC <==>|Camada 2 Broadcast UDP 5678 & UDP 20561| RB
```

---

## 2. Fluxo de Engenharia 1: Reconhecimento e Bootstrap de RB Resetada (`0.0.0.0`) via MAC

Quando uma MikroTik RouterBoard é resetada sem configuração padrão (`no-defaults=yes`), ela fica sem endereço IP (`0.0.0.0`), sem bridge e sem DHCP Server (fazendo com que a placa Ethernet do Windows assuma um endereço APIPA `169.254.x.x/16`). O diagrama abaixo ilustra como o **NetAdmin RB Pro** resolve esse cenário automaticamente:

```mermaid
sequenceDiagram
    autonumber
    participant UI as Painel Web / Técnico
    participant API as RouterOSApiClient
    participant L2 as routeros_mactelnet_mndp.js
    participant RB as MikroTik RB (IP 0.0.0.0 / Porta etherX)

    UI->>API: Solicita Conexão / Provisionamento / Rotina (IP: 0.0.0.0, MAC: 48:A9:8A:...)
    API->>L2: discoverMndpNeighbors() em todas as placas locais (UDP 5678)
    L2->>RB: Broadcast UDP 5678 (0x00000000) via Placa Ethernet Física
    RB-->>L2: Pacote MNDP (TLV 1: MAC da Porta Ativa, TLV 7: Versão, TLV 12: Modelo, TLV 16: Porta ex. ether9)
    L2->>L2: isSameRouterBoardMac() valida família de MACs (Etiqueta ether1 vs Porta ether9)
    L2->>RB: PTYPE_START (UDP 20561) -> Sessão Camada 2 MAC-Telnet
    RB-->>L2: PTYPE_ACK (Bytes 14..15 = 0x0015, Bytes 16..17 = SessionId)
    L2->>RB: CPTYPE_BEGIN_AUTH + CPTYPE_PASSSALT (admin + \0 + Chave Pública EC-SRP5 33 bytes)
    RB-->>L2: CPTYPE_PASSSALT (49 bytes: Chave Pública RB 33B + Salt 16B)
    L2->>L2: Calcula Weierstrass Curve25519 (mtweiId -> mtweiTangle -> mtweiDoCrypto)
    L2->>RB: CPTYPE_PASSWORD (32B) + CPTYPE_USERNAME ("admin+ct200w") + TERM_TYPE ("dumb")
    RB-->>L2: CPTYPE_END_AUTH + Prompt Instantâneo "[admin@RouterOS] >"
    L2->>RB: /ip service set api disabled=no port=8728
    L2->>RB: /ip address add address=<IP_Alvo>/24 interface="ether9" comment="NETADMIN_MAC_BOOTSTRAP"
    L2->>RB: /ip address add address=169.254.x.1/16 interface="ether9" comment="NETADMIN_L2_LINK_TEMP"
    L2->>RB: PTYPE_END (Fecha MAC-Telnet)
    API->>RB: Conecta via Socket Binário TCP 8728 no IP de Bootstrap (Latência ~4ms)
    RB-->>UI: Sessão Binária 8728 Ativa e Pronta para Comandos Nativos!
```

---

## 3. Fluxo de Engenharia 2: Central de Automação com Posição de Firewall e Garantia `Read-After-Write`

Toda rotina ou comando executado na **Central de Automação** passa pelo motor [backend/routeros_automation_engine.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_automation_engine.js), que garante que nenhum passo seja considerado concluído sem comprovação real de leitura na RouterBoard:

```mermaid
sequenceDiagram
    autonumber
    participant UI as Central de Automação (UI)
    participant ENG as RouterOSAutomationEngine
    participant RB as MikroTik RouterBoard (API 8728)

    UI->>ENG: POST /api/routeros/automation/run-routine (steps, inputValues)
    loop Para cada Passo da Rotina (1..N)
        ENG->>ENG: Interpola variáveis {{vlan_id}}, {{interface_ip}}, {{fw_position}}, etc.
        ENG->>ENG: Converte sintaxe CLI para estrutura nativa API (apiMenuPath, action, attrs)
        ENG->>RB: Envia /<menu>/print (Verifica se registro já existe para Upsert Idempotente)
        alt Registro já existe na RB
            ENG->>RB: Envia /<menu>/set =.id=*XX =param=valor...
        else Novo registro
            ENG->>RB: Envia /<menu>/add =param=valor...
            RB-->>ENG: !done =ret=*XX
        end
        opt Se for Regra de Firewall (/ip/firewall/filter, nat, mangle) com Posição (1, 2, 3, TOP, BOTTOM)
            ENG->>RB: /ip/firewall/.../print (Filtra regras estáticas e localiza ID do índice alvo)
            ENG->>RB: /ip/firewall/.../move =numbers=*XX =destination=*TARGET_ID
        end
        ENG->>RB: GARANTIA READ-AFTER-WRITE: Envia /<menu>/print
        RB-->>ENG: Retorna tabela real atualizada da RB
        ENG->>ENG: Confirma presença do .id=*XX, valida todos os atributos e calcula posição real #N
    end
    ENG-->>UI: Retorna Relatório 100% Verificado ([GARANTIDO NA RB • .id=*XX | Posição #N])
```

---

## 4. Detalhamento Técnico de Todos os Módulos

### 4.1. Módulos de Backend (`backend/` & `server.js`)

| Módulo | Responsabilidade Técnica Principal |
| :--- | :--- |
| [server.js](file:///d:/Projetos/1%20-%20Scripts/RBM/server.js) | Servidor HTTP local zero-dependências com recarregamento dinâmico (*hot-reload*) dos módulos de `backend/` a cada requisição e roteamento dos endpoints `/api/*`. |
| [backend/db_storage.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/db_storage.js) | Persistência ACID local usando `node:sqlite` (`data/rbm.sqlite`), escrita atômica via arquivo temporário em `data/rbm_db.json`, gravação pré-aplicação no cofre `data/senhas_provisionadas.txt` e salvamento físico de scripts `.rsc` em `data/scripts/`. |
| [backend/routeros_api_client.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_api_client.js) | Implementação nativa do protocolo binário MikroTik API (`TCP 8728` / `TLS 8729`), codificação de comprimentos de 1 a 5 bytes, autenticação v6.43+/v7 e MD5 legado, e `connectWithFallback()` integrado ao Bootstrap Camada 2 por MAC. |
| [backend/routeros_rest_client.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_rest_client.js) | Cliente HTTP/HTTPS para comunicação com a REST API do RouterOS v7 (`/rest/system/identity`, `/rest/system/resource`, etc.). |
| [backend/routeros_ssh_winbox.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_ssh_winbox.js) | Scanner híbrido de rede local (`discoverLocalMikroTikDevices` combinando MNDP Camada 2 `UDP 5678`, tabela ARP, OUIs MikroTik incluindo `48:A9:8A` e sondagem TCP `8728`/`8291`/`80`), diagnóstico completo de hardware e abertura direta do executável `winbox64.exe`/`winbox.exe`. |
| [backend/routeros_auditor.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_auditor.js) | Conecta na RB real e extrai 17 árvores simultâneas (`/system/identity`, `/system/resource`, `/interface/ethernet`, `/interface/bridge`, `/interface/vlan`, `/ip/address`, `/ip/route`, `/interface/pppoe-client`, `/ip/dhcp-client`, `/interface/list/member`, `/ip/firewall/nat`, `/ip/firewall/filter`, `/ip/pool`, `/ip/dhcp-server`, `/tool/netwatch`, `/user`, `/interface/l2tp-client`). |
| [backend/routeros_provisioner.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_provisioner.js) | Executor nativo das **8 Etapas Oficiais** diretamente via comandos binários (`client.sendCommand`), com preservação de `admin-mac` na `Bridge_LAN`, migração de IP de bootstrap, adição de todas as portas LAN (`ether3..ether10`) à lista `LAN` e leitura de confirmação ao fim de cada etapa. |
| [backend/routeros_mactelnet_mndp.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_mactelnet_mndp.js) | Descoberta Camada 2 MNDP (`UDP 5678`), correspondência de família de MACs (`isSameRouterBoardMac`), criptografia elíptica **EC-SRP5 (`mtwei` / Weierstrass Curve25519)** em `BigInt` puro e cliente **MAC-Telnet (`UDP 20561`)** para bootstrap de RBs resetadas (`0.0.0.0`). |
| [backend/routeros_automation_engine.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_automation_engine.js) | Motor de execução de Comandos, Etapas e Rotinas parametrizadas (`{{variavel}}`), Upsert Idempotente via API Binária, posicionamento exato de regras de Firewall (`/move`) e Garantia Pós-Execução (`Read-After-Write Verification`). |

### 4.2. Módulos de Frontend (`js/` & `index.html`)

| Módulo | Responsabilidade Técnica Principal |
| :--- | :--- |
| [js/database.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/database.js) | Gerenciador de estado transacional ACID no navegador, gerador de senhas seguras compatíveis com RouterOS (sem `$`), registro pré-aplicação no cofre de senhas, catálogo persistente de Comandos e Rotinas de Automação e logs estruturados. |
| [js/routeros_generator.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/routeros_generator.js) | Compilador determinístico que gera o plano de provisionamento das 8 etapas e o script `.rsc` completo exportável. |
| [js/connection_engine.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/connection_engine.js) | Orquestrador cliente de conexão direta com a RB real, execução sequencial das 8 etapas, console interativo e disparo de rotinas de automação verificadas. |
| [js/audit_engine.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/audit_engine.js) | Motor *Compare & Sync* que compara campo a campo o estado real lido da RB com o cadastro do banco local e permite sincronização bidirecional. |
| [js/ui_components.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/ui_components.js) | Controlador visual de todas as abas, modais de risco (RB Nova vs. RB em Produção), modal de descoberta MNDP/ARP e **Central de Automação** (Editor de Comandos, Construtor de Rotinas e Executor com Inputs Dinâmicos e Preview em Tempo Real). |

---

## 5. Decisões Críticas de Engenharia e Problemas Reais Resolvidos em Campo

1. **Por que usar Comandos Binários Nativos (`sendCommand`) em vez de `/system/script` com `on-error={}`**:
   - No `RouterOS 6.48.6`, scripts enviados via `/system/script/add` exigem quebras de linha CRLF (`\r\n`) e interpretam qualquer caractere `$` dentro de aspas duplas como variável de ambiente. Quando um script era envolvido em `:do { ... } on-error={}`, erros de sintaxe ou conflitos de porta de bridge eram silenciados e a RB não sofria alterações. A execução via sentenças binárias diretas na API `8728` garante retorno imediato de `!done` ou `!trap` por comando.
2. **Por que fixar `admin-mac` na `Bridge_LAN` durante o Provisionamento em Quente (`LIVE_SAFE`)**:
   - Quando uma porta física onde o cabo do técnico está conectado (`ether3..ether5`) é adicionada à `Bridge_LAN`, a bridge pode assumir o MAC de outra porta de índice menor, invalidando a tabela ARP do Windows no meio da sessão TCP. Fixar `=auto-mac=no` e `=admin-mac=<mac_da_porta_ativa>` mantém o endereço MAC inalterado durante toda a transição Camada 2 → Camada 3.
3. **Por que separar `cleanUser` (`"admin"`) no cálculo EC-SRP5 e `"admin+ct200w"` no pacote `CPTYPE_USERNAME` do MAC-Telnet**:
   - O algoritmo criptográfico EC-SRP5 (`mtweiId`) valida o hash SHA-256 usando o nome exato do usuário cadastrado no RouterOS (`"admin"`). Entretanto, o subsistema de terminal do `mac-server` lê os modificadores de console anexados com `+` no pacote `CPTYPE_USERNAME`. Ao autenticar a curva elíptica com `"admin"` e enviar `"admin+ct200w"` no pacote de usuário, a autenticação EC-SRP5 é aprovada e o modificador `+t` desativa a sondagem VT100 (`\x1BZ`), liberando o prompt `[admin@RouterOS] >` instantaneamente.
4. **Arquitetura Flexível de Interfaces (`networkInterfaces` — Bridges e VLANs Desacopladas)**:
   - Em vez de amarrar o esquema de dados a campos fixos obrigatórios (`bridgeLanIp`, `vlan10AdmIp`, `vlan20ClienteIp`), o modelo `v4.2.0+` introduz a estrutura normalizada `equipment.networkInterfaces` ([js/database.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/database.js)):
     - **`type: 'bridge'`**: `{ type: 'bridge', name: 'Bridge_LAN', ip: '192.168.1.1/24', pool: '100-250' | '-', ports: '3,4,5' }`
     - **`type: 'vlan'`**: `{ type: 'vlan', vlanId: 15, name: 'vlan15', ip: '10.0.10.1/23', pool: '-', parentInterface: 'Bridge_LAN' | 'ether4-LAN' }`
   - As funções `parseCidrDetails(cidr, isBridgeLan, customPoolStr)`, `parseBridgePortNames(portsStr)` e `resolveParentInterfaceName(parentStr, bridgesConfig)` em [backend/routeros_provisioner.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_provisioner.js) e [js/routeros_generator.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/routeros_generator.js) convertem expressões como `100-250` ou `100 ao 250` em faixas de IP completas (`192.168.1.100-192.168.1.250`), interpretam `-` como interface sem servidor DHCP (`noDhcp: true`), mapeiam números de portas (`3,4,5`) para as interfaces físicas reais (`ether3-LAN, ether4-LAN, ether5-LAN`) e permitem que qualquer VLAN saia tanto por uma Bridge (`Bridge_LAN`) quanto diretamente por uma porta física dedicada.
5. **Gerenciamento Declarativo Completo do Estado da RB (`Desired State Management` & Restauração Integral — `v4.3.0`)**:
   - Para eliminar qualquer rigidez e permitir que o perfil do equipamento no banco guarde **100% do estado desejado ou extraído de uma RB em produção**, o esquema de `equipment` foi expandido com:
     - **`firewallRules` (Seção 4)**: Lista ordenada de regras para `/ip/firewall/filter`, `/ip/firewall/nat` e `/ip/firewall/mangle`, incluindo `chain`, `action`, `protocol`, `dstPort`, `srcAddress`, `dstAddress`, `inInterface`/`outInterface` (com suporte a prefixo `LIST:WAN` / `LIST:LAN`), `toAddresses`/`toPorts` e `position` (`1, 2, 3...`, `TOP`, `BOTTOM`). Na Etapa 6, [backend/routeros_provisioner.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_provisioner.js) aplica e posiciona cada regra usando `RouterOSAutomationEngine.executeAndVerifySingleCommand()`.
     - **`attachedRoutines` (Seção 4)**: Permite vincular rotinas da Central de Automação com inputs personalizados (`{{variavel}}`) diretamente à ficha do equipamento, executando-as automaticamente ao provisionar ou restaurar o estado da RB.
     - **`staticRoutes`, `dnsServers`, `dhcpLeaseTime`, `netwatchConfig`, `vpnConfig` e `portRenaming` (Seção 5)**: Controlam dinamicamente as Etapas 2, 5, 7 e 8.
     - **Captura Bidirecional (`importLiveStateIntoModalForm` e `syncRbToLocalDatabase`)**: O módulo [backend/routeros_auditor.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_auditor.js) lê todas as tabelas da RB física e reconstrói integralmente os objetos `networkInterfaces`, `links`, `firewallRules`, `staticRoutes`, `dnsServers`, `dhcpLeaseTime`, `netwatchConfig`, `vpnConfig` e `portRenaming`, permitindo salvar uma RB já configurada e reaplicar exatamente o mesmo estado no futuro.
6. **Arquitetura dos 3 Cenários Operacionais de Campo e Motor de Delta Seletivo (`computeIncrementalDelta` & `executeSelectiveChangesOnRealRb` — `v4.4.0`)**:
   - Em vez de expor escolhas técnicas de baixo nível (`LIVE_SAFE` vs `FULL_FACTORY_RESET`), a camada de decisão operacional foi redesenhada em torno dos **3 casos reais de uso**:
     1. **Cenário 1 (`CASE_1_FRESH_DEPLOY` — RB Zerada para Implantar)**: Padrão para equipamentos marcados como novos (`isNew: true`). Executa o Bootstrap por MAC se `0.0.0.0`, gera/salva as senhas de `admin` e `Lansoft` no cofre e aplica as 8 Etapas completas do cadastro.
     2. **Cenário 2 (`CASE_2_REPLACE_OR_RECONFIG` — Trocando de RB ou Reconfigurando Completa)**: Aplica 100% do estado declarativo do cadastro na RB substituta ou reconfigurada.
     3. **Cenário 3 (`CASE_3_INCREMENTAL_ONLY` — Adicionar/Alterar Apenas Configuração Específica)**: Padrão para equipamentos já em produção (`isNew: false`). O método `RouterOSRealProvisioner.computeIncrementalDelta(equipment, liveState)` compara cada Bridge, cada VLAN, cada Link WAN, cada Regra de Firewall/NAT, cada Rota Estática, VPN L2TP e DNS/Netwatch do cadastro com o que já está ativo na RB física, marcando automaticamente apenas o que é **NOVO ou ALTERADO** e executando somente os itens selecionados via `executeSelectiveChangesOnRealRb()` sem alterar senhas nem tocar nas configurações já existentes.
7. **Resiliência em Convergência de Bridge/RSTP (Auto-Retry Transparente + Botão `"Validar Etapa na RB e Prosseguir"` — `v4.5.0`)**:
   - Na Etapa 3, adicionar a porta física ativa (`ether3..ether10`) a uma Bridge faz o kernel RouterOS recalcular o estado de encaminhamento RSTP, o que pode encerrar momentaneamente o socket TCP `8728` (`Cliente RouterOS API não está conectado`).
   - Para eliminar falhas por oscilação de link:
     - O `RouterOSRealProvisioner` ordena as portas para adicionar a porta física com link ativo (`running === 'true'`) por último e envolve `client.sendCommand` em um **Auto-Reconnector** (até 4 tentativas com backoff de 1.5s a 4.5s).
     - O `ConnectionEngine.executeProvisioningByStages` realiza até **3 tentativas automáticas por etapa (`STAGE_RETRY`)** com espera de convergência de 2.2s.
     - Caso a perda de conexão persista além das tentativas automáticas, a máquina de estados pausa a execução (sem encerrar o processo) e habilita na interface o botão **"Validar Etapa na RB e Prosseguir"**, que aciona `/api/routeros/verify-stage` (`RouterOSRealProvisioner.verifyStageAppliedOnRealRb`), comprova se a etapa foi concluída na RB (ou completa seus comandos restantes) e retoma imediatamente o fluxo até a Etapa 8.
8. **Fluxo de Cadastro por Ações e Multiplexação por `subAction` (`v4.6.0`)**:
   - O cadastro oferece três saídas (`saveEquipmentForm`, `saveEquipmentFormAndDownloadFromRb`, `saveEquipmentFormAndProvisionNow`) e a lista possui `downloadRbStateDirectly` (inspect + sync + `isNew=false`).
   - Para evitar dependência de reinício do servidor e rotas novas, `/api/routeros/provision-stage` multiplexa `subAction`: `DELTA_PREVIEW` (comparação), `SELECTIVE_APPLY` (aplicação incremental) e `VERIFY_STAGE` (validação de etapa), todas tratadas por `RouterOSRealProvisioner.executeStageOnRealRb`. O front usa `_postJsonSafe` para tratar respostas não-JSON.
   - A UI incremental (`renderDeltaList`) filtra apenas itens `isNewOrModified`; o checkbox de risco só é exigido na reconfiguração completa (`CASE_1`/`CASE_2`).
9. **Provisionamento Offline via Script `.rsc` + Instruções (`v4.8.0`)**:
   - O cadastro do equipamento alimenta `RouterOSGenerator.generateOfflineProvisioningPackage(equipment, credentials, { allRoutines })` ([js/routeros_generator.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/routeros_generator.js)), que compila as 8 Etapas Oficiais em um script `.rsc` importável manualmente (`/import file-name=...`) e em um documento de instruções Markdown.
   - O script **não inclui** `/system reset-configuration` como comando ativo (apenas nas instruções/cabeçalho), pois o reset reiniciaria a RB e abortaria a importação. O fluxo padrão é: reset `no-defaults=yes` → reboot → WinBox via MAC → upload em Files → `/import`.
   - As regras de Firewall/NAT/Mangle são emitidas na **ordem final exata** simulando a inserção/movimentação sequencial do motor online (`TOP`/`1..N`/`BOTTOM`), incluindo etapas de rotinas vinculadas. Portas físicas inexistentes em modelos menores são protegidas por guardas `:if ([:len [/interface ... find ...]] > 0)`.
   - As senhas de `admin`/`Lansoft` seguem a mesma regra do fluxo online: são geradas e gravadas no cofre (`data/senhas_provisionadas.txt` + SQLite + log) **antes** da exportação e reutilizadas enquanto o equipamento mantiver o pacote offline registrado (`equipment.offlineProvisioning`).
   - O endpoint `POST /api/offline/export` ([server.js](file:///d:/Projetos/1%20-%20Scripts/RBM/server.js) + `DbStorage.saveOfflinePackage` em [backend/db_storage.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/db_storage.js)) persiste cópias em `data/scripts/`, enquanto o modal `#offline-provisioning-modal` ([index.html](file:///d:/Projetos/1%20-%20Scripts/RBM/index.html) + [js/ui_components.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/ui_components.js)) exibe preview, instruções e botões de cópia/download.
10. **Responsividade Mobile, Assets Locais e Consistência Online/Offline (`v4.8.0`)**:
   - Em telas menores, a navegação vira barra horizontal rolável (`nav-scroll`), o cabeçalho compacta e as tabelas com `.responsive-table` são renderizadas como cartões via `data-label`; modais usam `max-h`/flex com área interna rolável.
   - Tailwind e FontAwesome são servidos localmente por `assets/vendor/` (com cache e MIME corretos no `server.js`), permitindo uso em campo sem internet.
   - O backend [backend/routeros_provisioner.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_provisioner.js) passou a usar `getEffectivePortMap`/`resolvePhysicalPortName` (respeitando `portRenaming` e `link.port`), WAN 2 com PPPoE/IP fixo/DHCP e Netwatch com `timeout`, mantendo paridade com o gerador offline.
11. **VPN Corporativa Lansoft — OpenVPN com Certificado e WireGuard (`v4.9.0`)**:
   - O cadastro (`vpnConfig`) ganhou `type` (`openvpn`/`wireguard`) e parâmetros completos: OpenVPN (`connectTo` padrão `187.49.176.134`, porta `1195`, `mode=ip`, `user=ary`, `profile=default`, `certificate`, `verify-server-certificate`, `auth=sha1`, `cipher=aes256`, `use-peer-dns`, `add-default-route`) e WireGuard (`private-key`, `address`, `public-key`, `preshared-key`, `endpoint`, `allowed-address`, `persistent-keepalive`).
   - Certificados OpenVPN são enviados via `POST /api/vpn/certificates/upload` e armazenados em `data/certificados/<EMPRESA/ALIAS>/` por [backend/vpn_cert_store.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/vpn_cert_store.js) (fora do Git). O [backend/routeros_vpn_helper.js](file:///d:/Projetos/1%20-%20Scripts/RBM/backend/routeros_vpn_helper.js) envia o PEM/CRT para `Files` da RB, executa `/certificate import`, garante o nome do certificado e cria/atualiza `/interface/ovpn-client`; para WireGuard cria/atualiza `/interface/wireguard`, `/ip address` e `/interface/wireguard/peers`.
   - O gerador offline [js/routeros_generator.js](file:///d:/Projetos/1%20-%20Scripts/RBM/js/routeros_generator.js) emite os comandos equivalentes e inclui o certificado nas instruções/pacote; o auditor extrai `ovpn-client`, `wireguard`, `wireguard/peers` e `certificate`; o delta/aplicação seletiva usa a categoria `VPN_CONFIG`.
12. **Console Claro inspirado no MKController, Device Overview e Alertas de Frota (`v5.0.0`)**:
   - Tema claro MKController aplicado via configuração do Tailwind (escala `gray` invertida + superfícies brancas) e overrides CSS para textos/acentos, mantendo modais, tabelas e componentes legados coerentes.
   - `showDetailsModal` foi redesenhado como **Device Overview** com submenu lateral (General information, Interfaces/IP, Internet Link, VPN Corporativa, Firewall & Serviços, Backups/Offline, Histórico), cards de resumo e telemetria.
   - `routeros_ssh_winbox.js` passou a extrair CPU/memória/storage/uptime detalhados; `ui_components.js` persiste `equipment.lastDiagnostic` e exibe CPU, Memória, Storage e Uptime a partir da última leitura real.
   - Inventário ganhou busca/filtro e o dashboard ganhou o painel `Pendências & Alertas da Frota`.
   - O modelo de VPN permanece **cliente final → empresa de TI** (túnel de saída OpenVPN/WireGuard); funcionalidades cloud-native do MKController (NATCloud, UniFi/Starlink, Voucher/ISP billing, SSO) não são aplicáveis ao escopo local atual e ficam registradas no roadmap.
13. **Menu Organizado, Monetização WiFi e Filtro de Conteúdo Open Source (`v5.1.0`)**:
   - Sidebar agrupada em **Dispositivos** (MikroTik, Automação RouterOS, Auditoria), **Serviços** (Monetização WiFi, Filtro de Conteúdo) e **Sistema** (Logs, Banco & Cofre), mantendo rolagem horizontal no mobile.
   - `js/wifi_monetization.js` + estado `wifiPlans`/`voucherBatches`: planos (duração, rate-limit, dados, simultâneos, preço), lotes de vouchers, controle de vendas/receita, cartões imprimíveis e geração de script RouterOS `/ip hotspot user profile` + `/ip hotspot user` com `limit-uptime`/`limit-bytes-total` (e setup básico opcional de Hotspot).
   - `backend/content_filter.js`: sincroniza listas open-source (StevenBlack Unified, AdAway, AdGuard DNS Filter, OISD Small) para `data/content_filter/`; `POST /api/content-filter/apply` aplica/remove entradas `/ip dns static` com comentário `RBM_CF` via API Binária; `POST /api/content-filter/export` gera e salva `data/scripts/filtro_conteudo_<alias>.rsc`; `equipment.contentFilter` registra habilitação, fontes, limite de domínios e último resultado por RB.
