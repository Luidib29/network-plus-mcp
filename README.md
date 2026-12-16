[![M8ven Score](https://m8ven.ai/badge/mcp/luidib29-network-plus-mcp-7ehgdt?v=45fcc94f8db6d32e153cdfe5c270631b)](https://m8ven.ai/mcp/luidib29-network-plus-mcp-7ehgdt?s=readme)

# 🌐 Network+ Troubleshooter & Study MCP Server

Un server **Model Context Protocol (MCP)** costruito in Python per combinare la **diagnostica di rete reale** con lo studio della certificazione **CompTIA Network+**.

Collega assistenti AI (come Claude Desktop, Cursor o VS Code) agli strumenti di networking del sistema operativo e a un database didattico su porte, protocolli e subnetting.

## 🛠️ I 10 Strumenti Inclusi (Mappati sul Modello OSI)

1. **`ping_host`** *(Livello 3 - ICMP)*: Verifica raggiungibilità, latenza (ms) e packet loss.
2. **`dns_lookup`** *(Livello 7 - DNS)*: Risoluzione dei nomi di dominio tramite `nslookup`.
3. **`check_arp_table`** *(Livello 2/3 - ARP)*: Analisi della cache ARP locale (associazioni IP ↔ MAC).
4. **`check_tcp_port`** *(Livello 4 - TCP)*: Verifica dello stato di una porta TCP tramite Three-Way Handshake.
5. **`subnet_calculator`** *(Livello 3 - IPv4)*: Calcolo completo di Network ID, Broadcast, Subnet Mask, Wildcard e host utilizzabili da notazione CIDR.
6. **`check_active_connections`** *(Livello 4/5 - Netstat)*: Ispezione delle porte in ascolto (`LISTENING`) e connessioni attive (`ESTABLISHED`).
7. **`trace_route`** *(Livello 3 - Routing)*: Tracciamento degli hop attraversati dai pacchetti verso una destinazione.
8. **`get_network_config`** *(Livello 2/3/7)*: Lettura completa della configurazione IP, Gateway, DHCP e DNS.
9. **`lookup_port_or_protocol`** *(Didattica Network+)*: Dizionario rapido delle principali porte, protocolli di trasporto (**TCP vs UDP**) e livello di sicurezza.
10. **`quiz_network_ports`** *(Didattica Network+)*: Generatore di quiz interattivi sulle porte e sui protocolli d'esame.

## 🚀 Installazione Rapida

```bash
git clone https://github.com
cd network-plus-mcp
python -m venv venv
# Su Windows:
.\venv\Scripts\activate
pip install -r requirements.txt
```

## ⚙️ Configurazione su Claude Desktop

Aggiungi questo blocco al tuo file `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "network-plus-troubleshooter": {
      "command": "C:\\PERCORSO\\AL\\PROGETTO\\venv\\Scripts\\python.exe",
      "args": [
        "C:\\PERCORSO\\AL\\PROGETTO\\server.py"
      ]
    }
  }
}
```
