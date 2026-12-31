# 🤖 Guia Mestre de Engenharia para Agentes de IA — NetAdmin RB Pro

> **Versão de Referência do Projeto:** `v5.1.0`  
> **Público-Alvo:** Modelos e Agentes Autônomos de Inteligência Artificial que forem atuar no desenvolvimento, depuração, manutenção ou evolução do NetAdmin RB Pro.  
> **Objetivo Deste Documento:** Fornecer contexto completo, histórico técnico, diretrizes arquiteturais, regras operacionais invioláveis e o estado exato do projeto para que qualquer IA possa assumir tarefas sem introduzir regressões ou desvios de padrão.

---

## 1. Identidade e Missão do Projeto

O **NetAdmin RB Pro** é uma plataforma profissional de **Engenharia de Redes, Provisionamento Padronizado, Gerenciamento Declarativo de Estado e Automação para Hardware MikroTik RouterOS (v6 e v7)**.

### Pilares Fundamentais:
1. **Hardware Real Exclusivo**: Todas as rotinas, testes e provisionamentos comunicam-se com **equipamentos MikroTik RouterBoard físicos reais**. Não existem nem devem ser criados simuladores, mocks ou fallbacks virtuais.
2. **Zero Dependências NPM / Sem Scripts `.BAT`**: O backend roda em **Node.js puro**, utilizando apenas módulos nativos da plataforma (`net`, `dgram`, `crypto`, `node:sqlite`, `http`, `fs`, `path`, `child_process`). Não há pasta `node_modules` nem chamadas a scripts `.bat` ou scripts de terminal que dependam de interpretadores externos não-nativos.
3. **Protocolos Nativos de Rede**:
   - **TCP 8728 / TLS 8729**: API Binária nativa do RouterOS (comprimento de palavras compactado em varint de 1 a 4 bytes, sentenças `/login`, `/print`, `/set`, `/add`, `/move`).
   - **REST API (RouterOS v7)**: Endpoints HTTPS `/rest/*` com autenticação Basic/Token.
   - **MNDP (UDP 5678)**: MikroTik Neighbor Discovery Protocol para localização de RBs na Camada 2 em todas as interfaces de rede locais.
   - **MAC-Telnet EC-SRP5 (UDP 20561)**: Protocolo de terminal sobre Camada 2 usando autenticação criptográfica por Curva Elíptica Weierstrass 25519 ($p = 2^{255}-19$) implementada nativamente com `BigInt`, permitindo bootstrap de RBs resetadas sem IP (`0.0.0.0`).
4. **Persistência ACID Dupla (SQLite + JSON Atômico)**:
   - Banco de dados relacional embarcado em `data/rbm.sqlite` via `node:sqlite`.
   - Snapshot legível transacional em `data/rbm_db.json`.

---

## 2. A Regra de Ouro das Pastas: `inicio_arquivos/` vs `inicio/`

Este é um dos pontos mais importantes de governança do repositório:

### ⚠️ A Pasta `inicio_arquivos/` — SOMENTE LEITURA / ESTRITAMENTE INTOCADA
- **Caminho:** [`d:\Projetos\1 - Scripts\RBM\inicio_arquivos\`](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio_arquivos/)
- **Conteúdo:** `inicio.md`, `passo_a_passo_config_rb.md`, `modelo_painel_de_gerenciamento_de_rb.html`.
- **Origem:** Contém as especificações corporativas originais com as quais o projeto foi concebido.
- **DIRETRIZ PARA AGENTES DE IA:** **NUNCA modifique, exclua, renomeie ou crie qualquer arquivo dentro de `inicio_arquivos/`**. Esta pasta é um registro histórico imutável.

### 📁 A Pasta `inicio/` — PLANEJAMENTO, GOVERNANÇA E INSUMOS DO USUÁRIO
- **Caminho:** [`d:\Projetos\1 - Scripts\RBM\inicio\`](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio/)
- **Conteúdo:**
  1. [`ROADMAP_FUTURAS_ALTERACOES.md`](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio/ROADMAP_FUTURAS_ALTERACOES.md): Documento oficial de governança contendo os 12 itens planejados, propostas técnicas detalhadas e campos formais de aprovação.
  2. [`img/`](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio/img/): Pasta reservada para imagens de mockups de interface que o usuário disponibilizará.
- **DIRETRIZ PARA AGENTES DE IA:** Todo planejamento futuro, registros de decisão pendente e controle de roadmap devem residir nesta pasta.

---

## 3. Regra Mandatória de Bloqueio da Reformulação de Interface (Item 9)

Ao trabalhar na evolução da interface visual (UX/UI):
- **Gatilho Obrigatório:** O Item 9 do roadmap (*Reformulação de Interface UX/UI*) **só pode ser iniciado quando existirem imagens e mockups reais salvos dentro de [`inicio/img/`](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio/img/)**.
- Se a pasta contiver apenas o `README.md` explicativo, a IA **deve manter o item em espera**, não devendo fazer suposições estéticas ou alterações não autorizadas no layout de `index.html`.

---

## 4. Histórico Completo de Engenharia (Fases 1 a 9 Já Entregues)

Abaixo está o resumo técnico de todas as fases já consolidadas na versão atual (`v5.1.0`):

### Fase 1 — Fundação e Regra Inviolável do Cofre de Senhas
- Criado o padrão corporativo de **8 Etapas Oficiais RouterOS**:
  1. Etapa 1: Identidade, Usuários e Troca de Senhas (`admin` e `Lansoft`).
  2. Etapa 2: Nomeação das Portas Físicas (`ether1` a `ether5`).
  3. Etapa 3: Camada 2 — Criação de Bridges e Sub-interfaces VLANs.
  4. Etapa 4: Camada 3 — Endereçamento IP de Bridges e VLANs.
  5. Etapa 5: Resolução DNS e Cache.
  6. Etapa 6: Criação de Pools DHCP.
  7. Etapa 7: Configuração de Redes e Servidores DHCP (com tempo de Lease).
  8. Etapa 8: Links WAN, Rotas, Firewall/NAT, Netwatch e VPN Corporativa.
- **Regra Crítica do Cofre:** As senhas dinâmicas geradas na Etapa 1 são **obrigatoriamente salvas em `data/senhas_provisionadas.txt` e no SQLite ANTES de qualquer comando ser enviado para a RouterBoard**.

### Fase 2 — Execução 100% Real via API Binária 8728
- Removidas todas as simulações e mocks.
- Scripts temporários com `:do {}` e caracteres sensíveis (como `$`) falhavam no RouterOS v6 (`6.48.6`). O provisionador foi reescrito para enviar comandos nativos diretos via API Socket 8728, com leitura *Read-After-Write* após cada comando.
- Implementado launcher nativo de WinBox (`child_process.execFile`) sem arquivos `.bat`.

### Fase 3 — Bootstrap Camada 2 de RB Resetada (`0.0.0.0`)
- Solução para placas de rede Windows em IP APIPA (`169.254.x.x`):
  1. Descoberta Camada 2 via MNDP (UDP 5678).
  2. Reconhecimento de família de MACs da mesma placa (`isSameRouterBoardMac`).
  3. Cliente nativo MikroTik MAC-Telnet (UDP 20561) com autenticação EC-SRP5 Curve25519 nativa com `BigInt`.
  4. Atribuição de IP transitório e ativação da API 8728 em Camada 2 para prosseguir com a automação.

### Fase 4 — Central de Automação e Verificação com Garantia na RB
- Cadastro de Comandos RouterOS parametrizáveis com `{{variavel}}`.
- Montagem de Rotinas encadeadas com suporte a passos com preenchimento obrigatório de inputs na execução.
- Posicionamento exato de regras de Firewall (`/ip firewall filter/nat/mangle`) usando parâmetro de posição (`1, 2, 3...`, `TOP`, `BOTTOM`) e comando `/move`.
- Verificação *Read-After-Write*: após aplicar, faz `/print` na RB real, extrai `.id=*XX` e confirma atributos e posição exata.

### Fase 5 — Construtor Dinâmico de Interfaces (`networkInterfaces`)
- Substituição do antigo modelo engessado com checkboxes obrigatórios por um construtor dinâmico:
  - **Tipo Bridge**: Permite nome livre, IP em CIDR, Pool DHCP (ou `-` sem DHCP) e portas físicas associadas (`3,4,5`).
  - **Tipo VLAN**: Permite ID livre (ex.: `15`), nome, IP em CIDR, Pool DHCP (ou `-`) e seleção da interface pai (`Bridge_LAN` ou qualquer porta física).
  - **Predefinições Rápidas Opcionais**: Botões de 1 clique (`+ Bridge_LAN`, `+ VLAN 10 ADM`, etc.) que preenchem valores recomendados sem obrigar o uso.

### Fase 6 — Perfil Declarativo de Estado (Firewall, Rotinas e Captura Integral)
- **Seção 4**: Cadastro dinâmico de regras de Firewall (`firewallRules`) com `chain`, `action`, portas, protocolos, interfaces e posições, além de rotinas vinculadas (`attachedRoutines`).
- **Seção 5**: Configuração de DNS, tempo de Lease DHCP, Failover Netwatch, VPN L2TP e nomes de portas.
- **Captura e Restauração de Estado**: Botão *"Importar Estado Atual da RB Física"* e módulo Compare & Sync que lê 17 tabelas da RB real e salva o perfil declarativo completo no banco local.

### Fase 7 — Arquitetura dos 3 Cenários Operacionais Reais
- **Cenário 1 — RB Zerada para Implantar (`CASE_1_FRESH_DEPLOY`)**: Bootstrap L2, geração de senhas no cofre e execução completa das 8 Etapas.
- **Cenário 2 — Trocando de RB ou Reconfiguração Completa (`CASE_2_REPLACE_OR_RECONFIG`)**: Aplicação integral de todas as configurações do cadastro na RB.
- **Cenário 3 — Adicionar/Alterar Apenas Configuração Específica (`CASE_3_INCREMENTAL_ONLY`)**:
  - Identifica o delta entre o cadastro e a RB física.
  - Executa exclusivamente os itens marcados como novos ou alterados, sem tocar nas senhas atuais nem nas configurações existentes.

### Fase 8 — Resiliência L2/L3 e Pausa de Segurança
- Tratamento da oscilação de link causada pelo RSTP na Etapa 3 (ao adicionar a porta do cabo na Bridge):
  1. Porta física ativa é colocada por último na bridge.
  2. Auto-reconexão no socket com backoff de até 4 tentativas por comando.
  3. Três tentativas automáticas por etapa (`STAGE_RETRY`).
  4. Botão interativo **"Validar Etapa na RB e Prosseguir"**: caso haja atraso na convergência de rede, o operador pode acionar a validação manual sem abortar o processo.

### Fase 9 — Fluxo de Cadastro Orientado a Ações (`v4.6.0`)
- Três botões de ação no rodapé do modal de edição/cadastro:
  1. *"Baixar Configs da RB Física e Salvar"*: Baixa tudo da RB e atualiza o cadastro para produção.
  2. *"Apenas Salvar Cadastro"*: Salva no banco local sem tocar na RB.
  3. *"Salvar e Aplicar na RB Agora"*: Salva e abre o provisionamento (RB nova = Cenário 1; RB produção = Cenário 3).
- Botão "Baixar configurações" (<i class="fa-solid fa-cloud-arrow-down"></i>) diretamente na lista de equipamentos.
- Modal incremental otimizado: exibe apenas o delta por padrão e botão verde de 1 clique sem exigir termo de risco.

### Fase 10 — Provisionamento Offline (`.rsc` + Instruções) (`v4.7.0`)
- Cadastro agora oferece também **"Salvar e Provisionar Offline (.RSC + Instruções)"** e botão de provisionamento offline na lista/ficha do equipamento.
- `RouterOSGenerator.generateOfflineProvisioningPackage()` gera script `.rsc` fiel às 8 Etapas Oficiais (incluindo posição exata de Firewall/NAT/Mangle e rotinas vinculadas) + instruções `instrucoes_provisionamento_<alias>.md`.
- Reset `no-defaults=yes` é pré-requisito documentado nas instruções/cabeçalho, mas não comando ativo do `.rsc` (para não interromper o `/import`).
- Senhas de `admin`/`Lansoft` são gravadas no cofre TXT/SQLite/log antes da exportação e persistidas em `equipment.offlineProvisioning`.
- Endpoint `POST /api/offline/export` salva cópias em `data/scripts/`; modal `#offline-provisioning-modal` permite copiar/baixar script e instruções.

### Fase 11 — Responsividade Mobile, Offline Assets e Consistência Online/Offline (`v4.8.0`)
- Layout mobile-first: navegação horizontal rolável abaixo de `lg`, cabeçalho compacto, tabelas `.responsive-table` convertidas em cartões abaixo de `768px`, modais com `max-h`/scroll interno e grids adaptados (`grid-cols-2` no dashboard mobile, formulários empilhados).
- Assets locais em `assets/vendor/` (Tailwind CSS e FontAwesome) com MIME/cache corretos no `server.js`, eliminando dependência de CDN em campo.
- Provisionador online alinhado ao cadastro: `resolveVlans`/`parseBridgePortNames` usam `getEffectivePortMap` (respeita `portRenaming`), Etapas 5/6 usam a porta real de cada link WAN, WAN 2 suporta DHCP/PPPoE/IP Fixo e Netwatch envia `timeout`.
- `server.js`: MIME completo, proteção de path traversal com `path.resolve`, cache de vendor, remoção de dupla carga de módulos em `/api/routeros/discover`; `showToast` com variantes visuais por tipo.

### Fase 12 — VPN Corporativa Lansoft (OpenVPN com Certificado + WireGuard) (`v4.9.0`)
- Dois tipos selecionáveis no cadastro (Seção 5): **OpenVPN** (padrão do print: `187.49.176.134`, porta `1195`, `mode=ip`, usuário `ary`, profile `default`, `certificate=fbclientes-cert`, `auth=sha1`, `cipher=aes256`, `use-peer-dns=yes`, `add-default-route=no`, `verify-server-certificate=no`) e **WireGuard** (chave privada, IP CIDR, chave pública do peer, preshared key opcional, endpoint/porta, allowed-address, persistent-keepalive; RouterOS v7).
- Certificado OpenVPN é anexado no cadastro, salvo em `data/certificados/<EMPRESA/ALIAS>/` (ignorado no Git) e enviado/importado na RB via `backend/routeros_vpn_helper.js`; endpoints `/api/vpn/certificates/upload` e `/api/vpn/certificates/file`.
- Provisionamento offline `.rsc` inclui `/certificate import` + `/interface ovpn-client` (ou comandos WireGuard) e instruções para enviar o certificado em `Files`; modal offline permite baixar o certificado.
- Auditoria lê `ovpn-client`, `wireguard`, `wireguard/peers` e `certificate`; delta/aplicação seletiva contemplam `VPN_CONFIG` preservando metadados locais do certificado.

### Fase 13 — Console Claro estilo MKController, Device Overview e Eficiência de Frota (`v5.0.0`)
- Análise do MKController (console público/screenshots + Knowledge Center): túnel VPN de saída do equipamento para a nuvem, console claro com submenu de dispositivo e cards de resumo, telemetria, alertas/observações, backups, histórico, NATCloud, UniFi/Starlink e Voucher/ISP. Validado que no nosso cenário a VPN é **cliente final → empresa de TI** (OpenVPN/WireGuard já implementados), sem necessidade de túnel para nuvem externa.
- Layout convertido para tema claro MKController (fundo `#f3f6fb`, superfícies brancas, azul primário, escala `gray` invertida no Tailwind + overrides de contraste) e topbar/sidebar redesenhadas.
- `showDetailsModal` virou **Device Overview** com submenu lateral e seções (General information, Interfaces/IP, Internet Link, VPN Corporativa, Firewall & Serviços, Backups/Offline, Histórico), cards de resumo e telemetria persistida (`equipment.lastDiagnostic`: CPU, memória, storage, uptime extraídos de `/system/resource`).
- Inventário com busca/filtro (`ALL/NEW/PROD/VPN`) e dashboard com painel **Pendências & Alertas da Frota** (equipamento novo, OpenVPN sem certificado, WireGuard incompleto, sem pacote offline).
- Funcionalidades cloud-native do MKController (NATCloud, UniFi/Starlink, Voucher, ISP billing, SSO) permanecem fora do escopo local e anotadas para roadmap; migração PostgreSQL planejada para próximo ciclo.

### Fase 14 — Menus Organizados, Monetização WiFi e Filtro de Conteúdo (`v5.1.0`, branch `feature/wifi-monetization-content-filter`)
- Menu lateral agrupado: Dispositivos (MikroTik, Automação RouterOS, Auditoria), Serviços (Monetização WiFi, Filtro de Conteúdo), Sistema (Logs, Banco Local & Cofre).
- Monetização WiFi: `js/wifi_monetization.js`, estado `wifiPlans`/`voucherBatches`, planos (duração/rate/dados/simultâneos/preço), lotes de vouchers, vendas/receita, impressão de cartões e script RouterOS de Hotspot (`/ip hotspot user profile` + `/ip hotspot user` com `limit-uptime`/`limit-bytes-total`, setup básico opcional).
- Filtro de Conteúdo: `backend/content_filter.js` sincroniza StevenBlack Unified, AdAway, AdGuard DNS Filter e OISD Small para `data/content_filter/`; aplica/remove `/ip dns static` `RBM_CF` na RB via API; exporta `data/scripts/filtro_conteudo_<alias>.rsc`; `equipment.contentFilter` controla por RB (fontes, limite 250–5000 domínios, status).

---

## 5. Mapeamento dos 12 Itens do Roadmap (`inicio/ROADMAP_FUTURAS_ALTERACOES.md`)

Qualquer IA que for implementar novos recursos deve consultar primeiro o roadmap e respeitar os campos de controle:

| # | Título | Foco Técnico | Status / Diretriz |
|---|---|---|---|
| **1** | **Transferência de Backup da RB para PC Local** | Download de `.backup` e `.rsc` via SFTP/REST na pasta `data/backups/`. Backup preventivo antes de qualquer modificação. | Planejado |
| **2** | **Sincronização Remota e Local** | Manter SQLite Offline-First e adicionar sincronizador para PostgreSQL corporativo com criptografia Zero-Knowledge no cofre. | Planejado |
| **3** | **VPN Client com Certificados** | Suporte a L2TP, IPsec e OpenVPN lendo certificados de compartilhamento UNC (`\\servidor\...`) ou Google Drive. | Planejado |
| **4** | **Servidor VPN Site-to-Client** | Servidor WireGuard (RouterOS v7) com geração de arquivos `.conf` e QR Code na tela para conexão móvel, além de L2TP/IPsec. | Planejado |
| **5** | **Padrão de Senhas Configurável** | Iniciais da empresa (sem `$`) ou aleatório parametrizável (comprimento e complexidade), persistindo antes do envio à RB. | Planejado |
| **6** | **Cadastro Hierárquico Corporativo** | Tabelas `companies` -> `branches` -> `equipments`. Filtros por empresa/loja na UI e herança de políticas de rede/IPAM. | Planejado |
| **7** | **Correção de Bug: Validação de Delta (Cenário 3)** | Resolver erro de JSON (`Unexpected non-whitespace character after JSON`), aplicar Two-Phase Commit com Read-After-Write e limpar o item aplicado da lista de deltas. | **BUG CRÍTICO** |
| **8** | **Correção de Bug: Falsas Divergências no Compare & Sync** | Criar `SemanticDiffNormalizer` para normalizar IPs/CIDRs, pools DHCP, listas de portas e valores nulos antes de comparar strings. | **BUG CRÍTICO** |
| **9** | **Reformulação de Interface UX/UI** | Redesign de telas baseado exclusivamente nos mockups que serão fornecidos pelo usuário. | **BLOQUEADO até imagens em `inicio/img/`** |
| **10** | **Arquitetura Multiplataforma Desacoplada** | Backend Node.js API REST + WebSockets alimentando Frontend Universal SPA/PWA (Web + Mobile) empacotado para Desktop (.exe) via **Tauri**. | Sugestão de Arquitetura |
| **11** | **Sistema de Autenticação Empresarial** | Login Usuário/Senha com hash forte (`argon2id`) + Certificados X.509 gerados pelo admin em 1 clique + 2FA (TOTP/App). | Planejado |
| **12** | **Proteção Anti-Brute Force e Captcha Leve** | Captcha SVG local simples (opera 100% offline sem depender de Google/Cloudflare), modo adaptativo (após 3 erros) e rate limiting. | Planejado |

### Como Operar os Campos de Controle no Roadmap:
Para cada item em `ROADMAP_FUTURAS_ALTERACOES.md`:
- `Aprovação da Sugestão`: `[x] Aprovada sugestão do especialista` ou `[x] Usar especificação do usuário`. Se o usuário optou por usar sua própria especificação, a IA deve seguir rigorosamente as regras dele.
- `Status`: Alterar de `[ ] Pendente` para `[x] Implementado na versão: vX.Y.Z` somente após a implementação completa, teste real e atualização da documentação.
- `Executar no próximo ciclo`: A IA só deve programar e alterar código para itens marcados com `[x] Sim`.

---

## 6. Diretrizes Técnicas Rígidas para Agentes de IA

Ao efetuar alterações no projeto, toda IA deve obedecer estritamente às seguintes regras:

### Regra 1 — Verificação de Sintaxe Obrigatória
Antes de considerar qualquer tarefa concluída, execute via comando no sandbox a verificação estática de sintaxe de todos os arquivos modificados:
```powershell
node --check server.js
node --check backend/routeros_provisioner.js
node --check backend/routeros_auditor.js
# ... e demais módulos alterados
```

### Regra 2 — Sincronização Obrigatória de Versão e Documentação
Nenhuma funcionalidade é entregue sem atualizar em conjunto:
1. Versão em `server.js` (header e logs de inicialização).
2. Versão em `js/database.js` (`APP_VERSION`).
3. [`README.md`](file:///d:/Projetos/1%20-%20Scripts/RBM/README.md).
4. [`ARCHITECTURE.md`](file:///d:/Projetos/1%20-%20Scripts/RBM/ARCHITECTURE.md).
5. [`API_ROUTEROS.md`](file:///d:/Projetos/1%20-%20Scripts/RBM/API_ROUTEROS.md).
6. [`inicio/ROADMAP_FUTURAS_ALTERACOES.md`](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio/ROADMAP_FUTURAS_ALTERACOES.md) (atualizando o status e a versão do item correspondente).

### Regra 3 — Zero Dependências Externas em Produção
- Não adicione bibliotecas pesadas via `npm` nem crie dependências de compilação C++ ou ferramentas de terceiros no servidor principal.
- Utilize o ecossistema nativo do Node.js (`crypto` para criptografia, `node:sqlite` para persistência, `dgram` para UDP, `net` para sockets TCP, `child_process` para utilitários do sistema operacional).

### Regra 4 — Transparência Máxima em Falhas do Hardware
- Se uma RouterBoard rejeitar um comando (por exemplo: porta já em uso, IP duplicado, sintaxe incompatível no RouterOS v6 vs v7), a mensagem de erro retornada pelo equipamento deve ser exibida **de forma literal e explícita** no log da interface.
- Nunca mascare falhas do hardware sob mensagens genéricas como "Falha na operação".

### Regra 5 — Links Clicáveis Formatados
- Em todas as comunicações com o usuário e nos documentos `.md`, utilize o formato padrão de links markdown com protocolo `file:///`:
  - Exemplo: `[README.md](file:///d:/Projetos/1%20-%20Scripts/RBM/README.md)`
  - Para linhas específicas: `[server.js#L50-L70](file:///d:/Projetos/1%20-%20Scripts/RBM/server.js#L50-L70)`

---

## 7. Mapa Rápido da Arquitetura de Código

```text
d:\Projetos\1 - Scripts\RBM\
├── index.html                        # SPA: Dashboard, Equipamentos, Automação, Auditoria, Logs, Cofre
├── server.js                         # Gateway HTTP, Hot-Reload e roteamento de APIs
├── GUIA_AGENTES_IA.md                # ESTE GUIA — Manual para agentes autônomos de IA
├── README.md                         # Documentação operacional e histórico completo
├── ARCHITECTURE.md                   # Decisões arquiteturais, diagramas e padrões
├── API_ROUTEROS.md                   # Especificação dos protocolos 8728, MNDP 5678 e MAC-Telnet 20561
├── inicio/                           # PASTA DE PLANEJAMENTO E TRABALHO
│   ├── ROADMAP_FUTURAS_ALTERACOES.md # Matriz de 12 itens com aprovação, status e execução
│   └── img/                          # Mockups de interface fornecidos pelo usuário (bloqueador do item 9)
├── inicio_arquivos/                  # SOMENTE LEITURA / INTOCADA (especificações originais)
├── backend/                          # Módulos Node.js de comunicação com hardware e persistência
│   ├── db_storage.js                 # SQLite nativo (node:sqlite) + JSON atômico + Cofre TXT
│   ├── routeros_api_client.js        # Parser binário da API RouterOS 8728
│   ├── routeros_rest_client.js       # Cliente HTTP/HTTPS para RouterOS v7 REST API
│   ├── routeros_ssh_winbox.js        # Launcher nativo do WinBox e scanner ARP
│   ├── routeros_auditor.js           # Extrator de 17 tabelas da RB real para auditoria
│   ├── routeros_provisioner.js       # Motor das 8 etapas, auto-retry e provisão incremental
│   ├── routeros_mactelnet_mndp.js    # MNDP UDP 5678 + MAC-Telnet EC-SRP5 UDP 20561 nativo
│   └── routeros_automation_engine.js # Motor de comandos, rotinas, posições de firewall e Read-After-Write
├── js/                               # Módulos Frontend Vanilla JS
│   ├── database.js                   # Estado reativo, cofre local e catálogo de rotinas
│   ├── routeros_generator.js         # Compilador de scripts RouterOS CLI + pacote offline (.rsc + instruções)
│   ├── connection_engine.js          # Orquestrador de chamadas de API, retries e verificação
│   ├── audit_engine.js               # Comparador declarativo (Base Local vs RB Real)
│   └── ui_components.js              # Gerenciador de interface, modais operacionais e formulários
└── data/                             # Diretório de persistência gerado automaticamente
    ├── rbm.sqlite                    # Banco relacional embarcado
    ├── rbm_db.json                   # Snapshot JSON completo
    ├── senhas_provisionadas.txt      # Cofre físico de senhas gravado pré-RB
    └── scripts/                      # Arquivos .rsc gerados por equipamento
```

---
*Fim do Guia. Qualquer agente de IA deve seguir estas diretrizes para manter a integridade, robustez e confiabilidade do NetAdmin RB Pro.*

