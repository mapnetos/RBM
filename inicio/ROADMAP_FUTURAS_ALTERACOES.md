# 🗺️ Roadmap — Futuras Alterações do NetAdmin RB Pro

> **Documento Oficial de Planejamento e Controle de Engenharia**  
> **Versão Base Atual da Aplicação:** `v5.1.0` (branch `feature/wifi-monetization-content-filter`)  
> **Diretrizes de Governança:**  
> - Nenhuma funcionalidade listada neste roadmap será implementada sem aprovação prévia dos campos de controle.  
> - Para cada item, preencha as caixas de seleção `[x]` para formalizar a aprovação da abordagem técnica e definir o que entra no próximo ciclo de desenvolvimento.

---

## Índice de Itens do Roadmap

1. [Transferência de Backup da RB para o Computador Local](#1-transferência-de-backup-da-rb-para-o-computador-local)
2. [Sincronização com Banco de Dados Remoto e Local](#2-sincronização-com-banco-de-dados-remoto-e-local)
3. [Configuração de VPN Client (L2TP, IPsec, OpenVPN) com Certificados](#3-configuração-de-vpn-client-l2tp-ipsec-openvpn-com-certificados)
4. [Configuração de Servidor VPN Site-to-Client (L2TP/IPsec e WireGuard)](#4-configuração-de-servidor-vpn-site-to-client-l2tpipsec-e-wireguard)
5. [Padrão de Senhas Configurável (Iniciais da Empresa ou Aleatório)](#5-padrão-de-senhas-configurável-iniciais-da-empresa-ou-aleatório)
6. [Cadastro Hierárquico: Empresa -> Matriz e Filiais -> Equipamentos MikroTik](#6-cadastro-hierárquico-empresa---matriz-e-filiais---equipamentos-mikrotik)
7. [Correção de Bug: Validação e Reconhecimento de Alterações Incrementais (Delta)](#7-correção-de-bug-validação-e-reconhecimento-de-alterações-incrementais-delta)
8. [Correção de Bug: Falsas Divergências na Comparação de Configurações (Compare & Sync)](#8-correção-de-bug-falsas-divergências-na-comparação-de-configurações-compare--sync)
9. [Reformulação de Interface UX/UI (Baseada em Mockups na Pasta `inicio/img/`)](#9-reformulação-de-interface-uxui-baseada-em-mockups-na-pasta-inicioimg)
10. [Arquitetura Multiplataforma Desacoplada (Backend API + Web, Mobile e Desktop)](#10-arquitetura-multiplataforma-desacoplada-backend-api--web-mobile-e-desktop)
11. [Sistema de Autenticação Empresarial (Usuário/Senha + Certificado Digital + 2FA)](#11-sistema-de-autenticação-empresarial-usuáriosenha--certificado-digital--2fa)
12. [Proteção Anti-Brute Force e Captcha Leve Configurável no Login](#12-proteção-anti-brute-force-e-captcha-leve-configurável-no-login)

---

## 1. Transferência de Backup da RB para o Computador Local

### Descrição da Funcionalidade
Permitir a geração e transferência automática dos arquivos de backup da MikroTik diretamente para o computador local onde o NetAdmin RB Pro está em execução:
- Arquivo binário completo proprietário do RouterOS (`.backup`).
- Arquivo de script de exportação textual completo e legível (`.rsc`).
- Armazenamento em diretório estruturado e versionado por data/hora e identificador do equipamento.
- Realização de snapshot de backup preventivo antes de qualquer modificação em lote ou individual (Cenários 1, 2 e 3).

### Sugestão Técnica do Especialista
1. **Comandos RouterOS**: Executar via API Socket 8728 os comandos nativos `/system backup save name="..." dont-encrypt=yes` e `/export file="..." show-sensitive`.
2. **Transferência Segura sem Bat**: Realizar o download direto dos arquivos gerados através de SFTP/SSH (porta 22) com a biblioteca `ssh2-sftp-client` no Node.js ou via REST API nativa do RouterOS v7 (`/rest/file`), eliminando scripts batch temporários.
3. **Estrutura de Armazenamento**: Salvar em `data/backups/<alias_equipamento>/<AAAA-MM-DD_HHmmss>/` contendo os arquivos `<alias>_<data>.backup` e `<alias>_<data>.rsc`.
4. **Interface e Restauração**: Adicionar botão "Baixar Backup Agora" no card do equipamento, modal de listagem histórica com tamanho/data e função de restauração de emergência.

### Campos de Controle
- **Aprovação da Sugestão:** `[ ] Aprovada sugestão do especialista` &nbsp;|&nbsp; `[ ] Usar especificação do usuário`
- **Status:** `[ ] Pendente` &nbsp;|&nbsp; `[ ] Implementado na versão: _____`
- **Executar no próximo ciclo:** `[ ] Sim` &nbsp;|&nbsp; `[ ] Não`

---

## 2. Sincronização com Banco de Dados Remoto e Local

### Descrição da Funcionalidade
Garantir operação local ininterrupta (Offline-First) em SQLite + JSON e adicionar sincronização opcional com banco de dados relacional externo centralizado (ex.: PostgreSQL, MySQL ou SQL Server) para gestão centralizada multi-unidades.

### Sugestão Técnica do Especialista
1. **Padrão Offline-First**: Manter o SQLite local (`data/rbm.sqlite`) como motor primário de alta velocidade para técnicos em campo sem conectividade garantida.
2. **Camada de Sincronização**: Criar um adapter de sincronização no backend com driver PostgreSQL (`pg`) ou MySQL (`mysql2`), com credenciais e pool configuráveis na aba "Banco Local & Cofre".
3. **Resolução de Conflitos e Auditoria**: Adicionar campos universais nas entidades (`id` UUIDv4, `updated_at` ISO8601, `version` numérico e `is_deleted` booleano). Em caso de divergência simultânea, aplicar regra de *Last-Write-Wins* com log detalhado de divergências.
4. **Cofre de Senhas Criptografado**: As senhas do cofre devem ser sincronizadas com o banco central criptografadas com chave mestre via AES-256-GCM, impedindo visualização direta no banco remoto (Zero-Knowledge).

### Campos de Controle
- **Aprovação da Sugestão:** `[ ] Aprovada sugestão do especialista` &nbsp;|&nbsp; `[ ] Usar especificação do usuário`
- **Status:** `[ ] Pendente` &nbsp;|&nbsp; `[ ] Implementado na versão: _____`
- **Executar no próximo ciclo:** `[ ] Sim` &nbsp;|&nbsp; `[ ] Não`

---

## 3. Configuração de VPN Client (L2TP, IPsec, OpenVPN) com Certificados

### Descrição da Funcionalidade
Capacidade de cadastrar e provisionar perfis de cliente VPN na MikroTik para integração com matriz ou nuvem:
- Protocolos suportados: **L2TP**, **L2TP/IPsec**, **IPsec (IKEv2)** e **OpenVPN**.
- Obtenção automática de certificados e chaves a partir de local corporativo definido pelo usuário: pasta de rede local compartilhada (UNC/SMB) ou pasta integrada do Google Drive.
- Provisionamento, injeção de certificados na RB e verificação de conexão.

### Sugestão Técnica do Especialista
1. **Conector de Repositório de Certificados**: Implementar módulo de leitura compatível com caminhos de rede UNC (`\\servidor\compartilhamento\certificados`) e integração com Google Drive via API Service Account do Google Workspace (ou mapeamento local do Google Drive Desktop).
2. **Importação Automatizada na RB**: Enviar certificados (`.crt`, `.key` ou `.p12`) para a MikroTik via SFTP/API e executar `/certificate import file-name=... passphrase=...`.
3. **Criação das Interfaces de Cliente**: Parametrizar `/interface l2tp-client`, `/interface ovpn-client` ou `/ip ipsec identity/peer` apontando para os certificados instalados.
4. **Validação Read-After-Write**: Verificar via API se a interface assumiu status `running=true` e se o túnel recebeu endereço IP dinâmico na tabela de roteamento.

### Campos de Controle
- **Aprovação da Sugestão:** `[ ] Aprovada sugestão do especialista` &nbsp;|&nbsp; `[ ] Usar especificação do usuário`
- **Status:** `[ ] Pendente` &nbsp;|&nbsp; `[ ] Implementado na versão: _____`
- **Executar no próximo ciclo:** `[ ] Sim` &nbsp;|&nbsp; `[ ] Não`

---

## 4. Configuração de Servidor VPN Site-to-Client (L2TP/IPsec e WireGuard)

### Descrição da Funcionalidade
Configurar a MikroTik como servidor VPN de terminação para acessos remotos de colaboradores e suporte técnico:
- **L2TP Server** com e sem IPsec.
- **WireGuard Server** de alta performance com geração de pacotes de configuração para clientes (arquivos `.conf` e QR Codes para leitura no celular).
- Cadastro de usuários/peers e abertura automática de regras de firewall/NAT necessárias.

### Sugestão Técnica do Especialista
1. **WireGuard (Recomendado RouterOS v7)**: Criar interface `/interface wireguard` na porta padrão 51820, gerar par de chaves e alocar subnet exclusiva (ex.: `10.250.0.0/24`). Para cada cliente cadastrado, criar `/interface wireguard peers` associado.
2. **Geração Automática de Configuração do Usuário**: O backend gera dinamicamente o arquivo `cliente.conf` e renderiza um QR Code na tela via biblioteca `qrcode` do Node.js, permitindo que técnicos apontem o app WireGuard e conectem imediatamente.
3. **L2TP/IPsec Server**: Configurar `/interface l2tp-server server`, perfil PPP com pool dedicado e credenciais seguras em `/ppp secret`.
4. **Regras de Firewall Automáticas**: Inserir regras automáticas no topo do Filter (portas UDP 51820 para WireGuard e UDP 500, 4500, 1701 para L2TP/IPsec) e mascaramento de saída para a LAN local.

### Campos de Controle
- **Aprovação da Sugestão:** `[ ] Aprovada sugestão do especialista` &nbsp;|&nbsp; `[ ] Usar especificação do usuário`
- **Status:** `[ ] Pendente` &nbsp;|&nbsp; `[ ] Implementado na versão: _____`
- **Executar no próximo ciclo:** `[ ] Sim` &nbsp;|&nbsp; `[ ] Não`

---

## 5. Padrão de Senhas Configurável (Iniciais da Empresa ou Aleatório)

### Descrição da Funcionalidade
Substituir o padrão fixo atual de senhas (`Adm!<ALIAS>#...`) por regras flexíveis e configuráveis:
- Opção 1: **Iniciais da Empresa** — substitui o prefixo `Adm` pelas iniciais da empresa/filial (ex.: Royal Express -> `RE`), combinadas com caracteres especiais e cadeia criptográfica.
- Opção 2: **Aleatória Parametrizável** — o usuário define o tamanho da senha (ex.: 12 a 32 caracteres) e o nível de complexidade (maiúsculas, minúsculas, números e símbolos).

### Sugestão Técnica do Especialista
1. **Módulo Centralizado `PasswordGeneratorService`**:
   - Modo Iniciais: Derivação de sigla a partir do nome corporativo + separadores especiais permitidos pelo RouterOS (ex.: `#`, `!`, `@`, `-`, excluindo expressamente o caractere `$` que causa conflitos com interpolação de variáveis no RouterOS CLI) + caracteres pseudo-aleatórios fortes (`crypto.randomBytes`).
   - Modo Aleatório: Gerador com parâmetros configuráveis via interface: `length` (slider de 8 a 32), `useUppercase`, `useLowercase`, `useNumbers`, `useSpecialChars`.
2. **Persistência Prévia Inviolável**: Manter a salvaguarda operacional: a senha é salva em `data/senhas_provisionadas.txt` e no banco local **antes** de qualquer comando de alteração ser disparado para a RB.
3. **Prévia e Confirmação**: Exibir prévia da senha gerada na interface com botão de revelar/copiar antes do disparo.

### Campos de Controle
- **Aprovação da Sugestão:** `[ ] Aprovada sugestão do especialista` &nbsp;|&nbsp; `[ ] Usar especificação do usuário`
- **Status:** `[ ] Pendente` &nbsp;|&nbsp; `[ ] Implementado na versão: _____`
- **Executar no próximo ciclo:** `[ ] Sim` &nbsp;|&nbsp; `[ ] Não`

---

## 6. Cadastro Hierárquico: Empresa -> Matriz e Filiais -> Equipamentos MikroTik

### Descrição da Funcionalidade
Evoluir a arquitetura de dados plana atual para uma árvore organizacional completa:
- Cadastro de **Empresas / Grupos Econômicos** (ex.: Grupo Royal, MM-MAC).
- Cadastro de **Unidades (Matriz e Filiais / Lojas do Grupo)** vinculadas à empresa (ex.: Matriz São Paulo, Filial Santos, Loja Centro).
- Associação de **Equipamentos MikroTik** à sua respectiva loja/filial.
- Visão unificada com filtros corporativos no dashboard e herança de configurações.

### Sugestão Técnica do Especialista
1. **Estrutura de Tabelas Relacionais**:
   - Tabela `companies`: `id, code, trade_name, legal_name, cnpj, password_policy, notes, created_at, updated_at`.
   - Tabela `branches`: `id, company_id, code, name, unit_type ('MATRIZ'|'FILIAL'), address, city, state, contact_name, contact_phone`.
   - Tabela `equipments`: Adicionar campos `company_id` e `branch_id` como chaves estrangeiras.
2. **Navegação e Filtros na UI**:
   - Adicionar seletor hierárquico no cabeçalho: `[Todas as Empresas] > [Todas as Filiais]`. Ao selecionar uma empresa, a lista de equipamentos filtra instantaneamente.
   - Visão em árvore no dashboard com indicadores de status de cada filial e seus roteadores.
3. **Herança Corporativa de Políticas**:
   - Parâmetros definidos na Empresa (ex.: padrão de senha, faixa de sub-redes VPN corporativa para evitar conflitos de IP entre filiais, regras de firewall globais) são herdados automaticamente pelas filiais, permitindo personalizações locais quando necessário.
4. **Migração Automática**: Script de migração que lê os equipamentos já cadastrados no SQLite/JSON, cria as empresas com base nos aliases existentes e faz a associação sem quebrar nenhum equipamento em produção.

### Campos de Controle
- **Aprovação da Sugestão:** `[ ] Aprovada sugestão do especialista` &nbsp;|&nbsp; `[ ] Usar especificação do usuário`
- **Status:** `[ ] Pendente` &nbsp;|&nbsp; `[ ] Implementado na versão: _____`
- **Executar no próximo ciclo:** `[ ] Sim` &nbsp;|&nbsp; `[ ] Não`

---

## 7. Correção de Bug: Validação e Reconhecimento de Alterações Incrementais (Delta)

### Descrição da Funcionalidade
Ao realizar uma alteração no cadastro de um equipamento MikroTik (ex.: adicionar uma nova VLAN, alterar uma regra de firewall ou trocar um link WAN) e mandar executar no **Cenário 3 (Apenas Alterações Específicas)**:
- O sistema deve executar exclusivamente o que foi modificado/adicionado sem tocar nas configurações pré-existentes.
- O sistema deve validar no hardware real via Read-After-Write se a alteração foi efetivamente aplicada com sucesso.
- Se confirmada a aplicação com sucesso, o item deve **sumir da lista de pendências/deltas**.
- Se a aplicação falhar ou for rejeitada pela RB, o sistema deve **manter o item visível, emitir um alerta em destaque e explicar detalhadamente o motivo técnico da falha**.

### Sugestão Técnica do Especialista
1. **Causa Raiz Identificada**:
   - O cálculo do delta compara o snapshot do cadastro contra o snapshot de hardware sem atualizar a assinatura de estado (`applied_state_hash`) após a execução.
   - Ocorre erro de resposta no modal (`Unexpected non-whitespace character after JSON at position 4`), provocado por retorno inconsistente ou texto cru impresso antes do cabeçalho JSON no endpoint `/api/equipments/:id/delta`.
2. **Solução Arquitetural de Two-Phase Commit**:
   - *Fase 1 (Sanitização e Resposta Estrita)*: Garantir que o endpoint de delta responda exclusivamente JSON válido com cabeçalho `Content-Type: application/json; charset=utf-8` e `try/catch` blindado.
   - *Fase 2 (Execução e Validação Read-After-Write)*: Após enviar o comando RouterOS (ex.: `/interface vlan add name=vlan50 vlan-id=50 ...`), consultar imediatamente a RB física (`/interface vlan print where name=vlan50`).
   - *Fase 3 (Limpeza e Confirmação)*: Se o registro existir no hardware com os exatos parâmetros cadastrados, o item é marcado como `SYNCHRONIZED` e removido da lista de deltas pendentes.
   - *Fase 4 (Gestão de Erro Resiliente)*: Se a RB retornar erro (ex.: *syntax error*, *already exists with that ID*, *interface does not exist*), o sistema exibe o motivo literal retornado pelo RouterOS em um card vermelho no modal com botão "Tentar Novamente" ou "Revisar Cadastro".

### Campos de Controle
- **Aprovação da Sugestão:** `[ ] Aprovada sugestão do especialista` &nbsp;|&nbsp; `[ ] Usar especificação do usuário`
- **Status:** `[ ] Pendente` &nbsp;|&nbsp; `[ ] Implementado na versão: _____`
- **Executar no próximo ciclo:** `[ ] Sim` &nbsp;|&nbsp; `[ ] Não`

---

## 8. Correção de Bug: Falsas Divergências na Comparação de Configurações (Compare & Sync)

### Descrição da Funcionalidade
Ao acionar a ferramenta de comparação entre a configuração cadastrada no sistema e a configuração real da RouterBoard física, a ferramenta atualmente acusa múltiplas divergências inexistentes (falso positivo), mesmo quando a RB está configurada exatamente de acordo com o cadastro.

### Sugestão Técnica do Especialista
1. **Causa Raiz Técnica**:
   - Comparação literal de strings sem normalização semântica de rede:
     - Notação de IP/Máscara: O cadastro possui `192.168.17.1/24`, enquanto o RouterOS pode retornar `/ip address` com propriedades separadas ou com máscara decimal (`netmask=255.255.255.0`).
     - Notação de Pools DHCP: Cadastro com `6-199` comparado com o formato expandido da RB `192.168.17.6-192.168.17.199`.
     - Valores Nulos e Defaults: Valores vazios `""`, `null`, `undefined`, `none` ou `-` sendo interpretados como divergências.
     - Sensibilidade de Caixa e Espaços: `Bridge_LAN` vs `bridge_lan`, ou espaços antes/depois de vírgulas nas listas de portas (`3,4,5` vs `3, 4, 5`).
2. **Implementação do `SemanticDiffNormalizer`**:
   - Normalização Canônica de IPs e Redes: Utilizar biblioteca de cálculo de sub-redes (`ip-cidr`) para comparar valores por representação binária e canônica.
   - Normalização Canônica de Pools: Converter intervalos resumidos para a forma completa do RouterOS antes de comparar.
   - Ordenação Canônica de Listas: Tratar listas de portas (`ether3, ether4, ether5`) como conjuntos (Sets) desordenados para que a ordem dos elementos não cause falso positivo.
   - Equivalência de Ausência: Tratar `null`, `""`, `none` e `-` como equivalentes lógicos para campos opcionais.
3. **Visual Diff na Interface**:
   - Exibir comparador lado a lado com três colunas: Parâmetro, Valor no Cadastro e Valor Real no Hardware. Itens idênticos ficam em verde; divergências legítimas ficam em amarelo com opção de "Alinhar Cadastro com a RB" ou "Aplicar Cadastro na RB".

### Campos de Controle
- **Aprovação da Sugestão:** `[ ] Aprovada sugestão do especialista` &nbsp;|&nbsp; `[ ] Usar especificação do usuário`
- **Status:** `[ ] Pendente` &nbsp;|&nbsp; `[ ] Implementado na versão: _____`
- **Executar no próximo ciclo:** `[ ] Sim` &nbsp;|&nbsp; `[ ] Não`

---

## 9. Reformulação de Interface UX/UI (Baseada em Mockups na Pasta `inicio/img/`)

### Descrição da Funcionalidade
Melhorar significativamente a usabilidade, fluidez e compreensão visual de todas as telas do sistema (cadastro de equipamentos, monitoramento, modais de provisionamento, logs de execução e auditoria).  
**Regra Estrita de Execução:** Este item **somente será iniciado e executado após o usuário inserir as imagens/mockups de telas desejadas dentro da pasta `inicio/img/`**.

### Sugestão Técnica do Especialista
1. **Gatilho de Bloqueio Automático**: O assistente e a equipe de desenvolvimento não alterarão layout ou CSS estrutural antes de inspecionar os arquivos visuais colocados pelo usuário em `d:\Projetos\1 - Scripts\RBM\inicio\img\`.
2. **Processo de Tradução de Design para Código**:
   - Ler e decompor os mockups fornecidos em componentes reutilizáveis.
   - Implementar layout responsivo moderno com TailwindCSS / componentes modulares, priorizando contraste ergonômico, espaçamento limpo e hierarquia visual clara para técnicos de campo e administradores de TI.
   - Adicionar microinterações úteis: badges de status de conectividade em tempo real, botões de ação rápida com tooltip explicativo e modais de execução com stepper de progresso visual claro.

### Campos de Controle
- **Aprovação da Sugestão:** `[ ] Aprovada sugestão do especialista` &nbsp;|&nbsp; `[ ] Usar especificação do usuário`
- **Status:** `[ ] Pendente` &nbsp;|&nbsp; `[ ] Implementado na versão: _____`
- **Executar no próximo ciclo:** `[ ] Sim` &nbsp;|&nbsp; `[ ] Não`

---

## 10. Arquitetura Multiplataforma Desacoplada (Backend API + Web, Mobile e Desktop)

### Descrição da Funcionalidade
Adequar a arquitetura da aplicação para operar como um **Backend Desacoplado (API First)**, permitindo que a mesma inteligência e banco de dados atendam a múltiplos clientes:
- Interface **Web** acessível via navegador em rede local ou VPN.
- Aplicativo **Mobile** para técnicos em campo no smartphone (Android/iOS).
- Aplicativo **Desktop nativo para PC** com instalador executável (`.exe`).

### Sugestão Técnica do Especialista (Análise de Arquitetura Moderna)
1. **Diagnóstico da Abordagem Tradicional**:
   - Desenvolver 3 bases de código completamente separadas (uma para Web, uma para Mobile em React Native/Flutter e outra para Desktop em C#/WPF) é um modelo ultrapassado para ferramentas de infraestrutura: quadruplica o custo de manutenção, atrasa correções de bugs e gera defasagem de funcionalidades entre plataformas.
2. **Abordagem Moderna Recomendada (Monorepo API-First com Código Compartilhado)**:
   - **Backend API Core (Node.js REST + WebSockets)**: Servidor desacoplado com endpoints RESTful documentados (OpenAPI/Swagger em `/api/docs`) e WebSockets para streaming de logs de provisionamento e status em tempo real.
   - **Frontend Universal SPA / PWA (Web & Mobile)**: Interface construída com React/Vue e TailwindCSS configurada como **Progressive Web App (PWA)** de alta performance. Permite acesso imediato via navegador e instalação direta na tela inicial de qualquer smartphone Android ou iPhone sem precisar publicar na Play Store / App Store.
   - **Desktop Nativo PC (.exe) via Tauri ou Electron**:
     - *Opção Recomendada (Tauri)*: Gera um executável `.exe` ultraleve (~15MB, consumo mínimo de memória RAM ~20MB, segurança nativa em Rust), empacotando o frontend e iniciando o backend embutido na bandeja do sistema (System Tray) com um duplo clique.
     - *Opção Alternativa (Electron)*: Solução robusta e amplamente conhecida, empacotando Node.js e Chromium em um executável unificado.
   - **Mobile Dedicado (Opcional via Capacitor)**: Caso haja necessidade futura de recursos nativos avançados do celular (leitor de QR Code pela câmera com alta performance, biometria facial), o mesmo frontend web é empacotado para Android (`.apk`) com Capacitor em poucas linhas de comando.

### Campos de Controle
- **Aprovação da Sugestão:** `[ ] Aprovada sugestão do especialista` &nbsp;|&nbsp; `[ ] Usar especificação do usuário`
- **Status:** `[ ] Pendente` &nbsp;|&nbsp; `[ ] Implementado na versão: _____`
- **Executar no próximo ciclo:** `[ ] Sim` &nbsp;|&nbsp; `[ ] Não`

---

## 11. Sistema de Autenticação Empresarial (Usuário/Senha + Certificado Digital + 2FA)

### Descrição da Funcionalidade
Implementar autenticação de padrão bancário/corporativo com suporte a três modalidades flexíveis:
- **Autenticação Padrão**: Usuário e senha com criptografia forte e controle de perfis de acesso.
- **Autenticação por Certificado Digital**: Autenticação mútua baseada em certificados digitais X.509, com processo extremamente simples de emissão e revogação pelo próprio administrador.
- **Segundo Fator de Autenticação (2FA / MFA)**: Código temporal de 6 dígitos via aplicativos autenticadores (Google Authenticator, Microsoft Authenticator, Authy).

### Sugestão Técnica do Especialista
1. **Camada 1 — Credenciais com Hash Seguro**:
   - Armazenar credenciais utilizando o algoritmo de hashing `argon2id` ou `bcrypt` com salt individual de alto custo.
   - Sessões gerenciadas por JSON Web Tokens (JWT) com assinatura assimétrica (RS256) e cookies seguros `httpOnly` + `SameSite=Strict`.
2. **Camada 2 — Certificado Digital Simplificado (mTLS / Client Certificates)**:
   - O NetAdmin RB Pro atua como uma Autoridade Certificadora Privada (CA Interna) utilizando o módulo nativo `crypto` do Node.js, sem dependência de softwares externos complexos como OpenSSL via CLI.
   - Na aba "Usuários e Segurança", o administrador clica em "Emitir Certificado para Técnico", informa o nome e o sistema gera na hora um arquivo `.p12` / `.crt` com validade configurável (ex.: 1 ano). O técnico instala o certificado com 2 cliques em seu Windows/Mac e o navegador autentica automaticamente sem necessidade de digitação de senha.
3. **Camada 3 — Segundo Fator de Autenticação (TOTP RFC 6238)**:
   - Integração com biblioteca `otplib` ou `speakeasy`: ao ativar 2FA, a tela exibe o QR Code para leitura no celular e fornece 8 códigos de backup (Scratch Codes) para recuperação em caso de perda do aparelho.
4. **Controle de Acesso Baseado em Papéis (RBAC)**:
   - Perfis: `SuperAdmin` (acesso total e criação de certificados), `Admin de Rede` (configuração e provisionamento), `Técnico de Campo` (execução guiada e visualização) e `Auditor` (somente leitura de logs e backups).

### Campos de Controle
- **Aprovação da Sugestão:** `[ ] Aprovada sugestão do especialista` &nbsp;|&nbsp; `[ ] Usar especificação do usuário`
- **Status:** `[ ] Pendente` &nbsp;|&nbsp; `[ ] Implementado na versão: _____`
- **Executar no próximo ciclo:** `[ ] Sim` &nbsp;|&nbsp; `[ ] Não`

---

## 12. Proteção Anti-Brute Force e Captcha Leve Configurável no Login

### Descrição da Funcionalidade
Proteger a tela de login do NetAdmin RB Pro contra ataques automatizados de força bruta e tentativas repetidas de invasão através de:
- Opção de ativar ou desativar desafio de **Captcha simples**.
- Limitação de taxa de requisições (Rate Limiting) por endereço IP de origem.

### Sugestão Técnica do Especialista
1. **Captcha Local Leve e Offline-Friendly (Sem Dependência de Nuvem)**:
   - Ferramentas tradicionais como Google reCAPTCHA v2/v3 ou Cloudflare Turnstile falham quando o técnico está trabalhando em redes locais sem acesso à internet externa.
   - Sugestão: Utilizar gerador de Captcha SVG local no Node.js (ex.: `svg-captcha`), gerando desafios visuais matemáticos ("7 + 4 = ?") ou caracteres alfanuméricos distorcidos renderizados diretamente pelo backend em SVG puro, com validação de sessão temporária de uso único.
2. **Configuração de Ativação Flexível**:
   - Adicionar no painel administrativo as opções:
     - `Desativado`: Login direto (ideal para laboratório ou ambiente interno isolado).
     - `Sempre Ativo`: Exige captcha em todas as tentativas de login.
     - `Inteligente / Adaptativo (Recomendado)`: O captcha só é exibido na tela após 3 tentativas consecutivas de login incorreto a partir do mesmo IP.
3. **Bloqueio Temporário Progressivo (Rate Limiting)**:
   - Bloquear requisições por 15 minutos caso ocorram mais de 5 tentativas consecutivas com falha, com cabeçalho `Retry-After` e registro de alerta no log de segurança da aplicação.

### Campos de Controle
- **Aprovação da Sugestão:** `[ ] Aprovada sugestão do especialista` &nbsp;|&nbsp; `[ ] Usar especificação do usuário`
- **Status:** `[ ] Pendente` &nbsp;|&nbsp; `[ ] Implementado na versão: _____`
- **Executar no próximo ciclo:** `[ ] Sim` &nbsp;|&nbsp; `[ ] Não`

---

### Observações Gerais de Engenharia
- **Ambiente de Referência:** Todos os recursos desenvolvidos seguirão rigorosamente as premissas do NetAdmin RB Pro: execução direta e em tempo real no hardware MikroTik via API Socket (8728) ou REST API RouterOS v7, validação ativa *Read-After-Write*, persistência atômica prévia de senhas e sincronismo rigoroso entre arquivos e documentação técnica.
- **Diretório de Imagens de Referência:** Criada a pasta [`inicio/img/`](file:///d:/Projetos/1%20-%20Scripts/RBM/inicio/img/) reservada exclusivamente para o recebimento de capturas de tela e mockups da nova interface solicitada no item 9.
