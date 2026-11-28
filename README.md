# Campus Radar — Inventário de Rede & Wireshark Portátil

Ferramenta portátil para descobrir, contar e classificar **computadores**, **celulares/tablets** e **equipamentos de infraestrutura** conectados em uma rede (como laboratórios ou Wi-Fi de faculdade), usando uma instalação local do **Wireshark/tshark 4.4.19** e o servidor **Wireshark MCP 4.0.0**.

---

## Sumário
- [Estrutura da Pasta](#estrutura-da-pasta)
- [Como Iniciar](#como-iniciar)
- [As Duas Interfaces (Modo Leigo e Modo TI)](#as-duas-interfaces-modo-leigo-e-modo-ti)
- [Como a Classificação Funciona](#como-a-classificação-funciona)
- [Uso pela Linha de Comando (CLI)](#uso-pela-linha-de-comando-cli)
- [Wireshark, tshark e Wireshark MCP Portáteis](#wireshark-tshark-e-wireshark-mcp-portáteis)
- [Limitações em Redes Universitárias](#limitações-em-redes-universitárias)

---

## Estrutura da Pasta

| Arquivo / Pasta | Função |
| --- | --- |
| `index.html` | **Modo Leigo** — tela clara e simples, com grade de quadradinhos por aparelho e opção de mostrar IPs |
| `ti.html` | **Modo TI** — painel escuro com tabela técnica completa, OUI, portas, TTL, `.pcap`, CSV/JSON e telemetria ao vivo |
| `scanner.py` | Motor de descoberta ativa (ping, ARP, mDNS, SSDP, portas) e análise passiva de `.pcap`/`.pcapng` via `tshark` |
| `server.py` | Servidor web Starlette/Uvicorn + stream SSE de telemetria ao vivo (`/api/stream`) |
| `bin/campus-radar` | Atalho principal para subir o servidor web e abrir os painéis |
| `bin/` | Wrappers portáteis (`wireshark`, `tshark`, `capinfos`, `dumpcap`, `editcap`, `mergecap`, `text2pcap`, `wireshark-mcp`) |
| `wireshark-local/` | Binários, bibliotecas e base OUI do Wireshark 4.4.19 extraídos localmente (sem instalar no sistema global) |
| `.venv/` | Ambiente virtual Python 3.13 com `wireshark-mcp`, `starlette` e `uvicorn` |
| `scan_results.json` | Último relatório salvo automaticamente pelo scanner ou servidor |
| `mcp-config.json` | Exemplo de configuração para registrar o `wireshark-mcp` local em clientes MCP |
| `SKILL.md` | Guia de perfil de análise forense/redes usando o `wireshark-mcp` |

---

## Como Iniciar

Execute no terminal dentro desta pasta:

```bash
./bin/campus-radar
```

Depois abra no navegador:
- **Modo Leigo:** `http://127.0.0.1:8765`
- **Modo TI:** `http://127.0.0.1:8765/ti`

Para trocar a porta ou liberar acesso na rede local:

```bash
./bin/campus-radar --host 0.0.0.0 --port 9000
```

---

## As Duas Interfaces (Modo Leigo e Modo TI)

### 1. Modo Leigo (`index.html`)
Projetado para qualquer pessoa usar sem conhecimento técnico:
- **3 cartões de contagem:** Total conectado, Computadores e Celulares.
- **Grade de quadradinhos:** cada aparelho detectado aparece como um quadradinho colorido por tipo (`💻`, `📱`, `🌐`).
- **Chave `Mostrar IPs`:** desligada por padrão; quando ativada, exibe o IP dentro de cada quadradinho.
- **Modal 1 (Simples):** ao clicar em um quadradinho, explica em linguagem comum o que é o aparelho, sua marca ou privacidade Wi-Fi, com botão opcional para revelar o IP.

### 2. Modo TI (`ti.html`)
Projetado para equipe técnica e análise com Wireshark:
- **Contadores compactos:** Dispositivos únicos, IPs observados, Computadores, Celulares, Infraestrutura, Outros e MAC Aleatório (`LAA`).
- **Contexto & Telemetria ao vivo:** taxa RX/TX em tempo real, status do `tshark`, interface ativa, conexões (`ss`) e chips clicáveis de fabricantes OUI.
- **Controles completos:** seleção de interface/CIDR, checagem de portas (`22, 80, 443, 445, 3389, 62078, 5555, 9100`), descoberta mDNS/SSDP/ARP-wake, upload de `.pcap`/`.pcapng` e exportação CSV/JSON.
- **Tabela técnica:** inclui IP, MAC (com tags `LAA` e `MAC Dup`), fabricante OUI, hostnames/serviços, portas abertas, TTL/pacotes/bytes, fonte (`active_scan`, `pcap`, `demo`), confiança e filtro Wireshark copiável com 1 clique.
- **Modal 2 (Inspetor Técnico):** exibe pontuação por categoria, evidências, DHCP Vendor Class, HTTP User-Agent, filtro de exibição Wireshark e comando `./bin/tshark` equivalente.

---

## Como a Classificação Funciona

O `scanner.py` combina múltiplas evidências (com pontuação transparente e índice de confiança) antes de classificar um dispositivo:

1. **Base OUI oficial do Wireshark (`tshark -G manuf`):** mais de 58 mil prefixos de fabricantes para diferenciar placas de PC/notebook (Dell, Lenovo, Intel, Realtek) de fabricantes móveis (Samsung, Xiaomi, Motorola) e infraestrutura (Cisco, Ubiquiti, MikroTik, Epson).
2. **Detecção de MAC Randomization (bit LAA):** verifica o bit *Locally Administered* no primeiro octeto do MAC, padrão adotado por Android 10+ e iOS 14+ em redes Wi-Fi.
3. **Hostnames e Serviços:** DNS reverso, mDNS/Avahi (`_workstation._tcp`, `_ipp._tcp`, `_apple-mobdev`), DHCP Option 12/60 e NetBIOS.
4. **Portas de Identificação:** por exemplo, `62078` (iOS Sync/lockdownd), `5555` (Android ADB), `3389` (Windows RDP), `445` (SMB) e `9100` (impressora RAW).
5. **Análise Passiva de PCAP:** extrai também HTTP `User-Agent`, `ip.ttl` (ex.: `128` típico de Windows) e `dhcp.option.vendor_class_id`, filtrando IPs públicos externos para não contar servidores da internet como dispositivos locais.

---

## Uso pela Linha de Comando (CLI)

```bash
# Listar interfaces e sub-redes detectadas neste computador
.venv/bin/python3 scanner.py interfaces

# Vasculhar automaticamente a sub-rede local e salvar em scan_results.json
.venv/bin/python3 scanner.py scan

# Vasculhar uma faixa CIDR específica (sem checagem de portas)
.venv/bin/python3 scanner.py scan --cidr 192.168.1.0/24 --no-ports

# Analisar passivamente uma captura do Wireshark
.venv/bin/python3 scanner.py pcap caminho/da/captura.pcapng

# Gerar dados demonstrativos de campus
.venv/bin/python3 scanner.py demo
```

---

## Wireshark, tshark e Wireshark MCP Portáteis

Todos os binários funcionam de forma isolada dentro desta pasta através dos wrappers em `bin/`:

```bash
# Abrir o Wireshark gráfico local
./bin/wireshark

# Executar tshark ou verificar ferramentas do MCP
./bin/tshark --version
./bin/wireshark-mcp doctor

# (Opcional) Carregar binários e variáveis no shell atual
source ./env.sh
```

Para usar o servidor **Wireshark MCP** em clientes compatíveis (Antigravity IDE, Claude Code, Gemini CLI, Cursor), utilize a configuração de [mcp-config.json](mcp-config.json).

---

## Limitações em Redes Universitárias

- **Autorização:** execute varreduras ativas apenas com autorização da TI da faculdade; caso contrário, use o modo passivo com arquivos `.pcap`/`.pcapng`.
- **Segmentação por VLANs:** o computador enxerga apenas a sub-rede/VLAN onde está conectado (ex.: Wi-Fi de alunos separado dos laboratórios).
- **Wi-Fi Client Isolation:** pontos de acesso corporativos frequentemente bloqueiam comunicação direta entre clientes Wi-Fi, impedindo respostas ARP/ICMP entre celulares.
- **Captura ao vivo sem root:** a análise de arquivos `.pcap` funciona sem privilégios elevados. Para captura ao vivo em interfaces Linux com o `dumpcap` portátil, é necessário conceder capacidades ao binário:
  ```bash
  sudo setcap cap_net_raw,cap_net_admin=eip "wireshark-local/root/usr/bin/dumpcap"
  ```
