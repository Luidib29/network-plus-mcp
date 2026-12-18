[![M8ven Score](https://m8ven.ai/badge/mcp/luidib29/network-plus-mcp)](https://m8ven.ai/mcp/luidib29/network-plus-mcp?s=readme)

# 🌐 Network+ Troubleshooter & Study MCP Server

Un server **Model Context Protocol (MCP)** in Python per unire **diagnostica di rete reale** e studio della certificazione **CompTIA Network+**.

Collega assistenti AI (per esempio Claude Desktop, Cursor o VS Code) a strumenti di rete del sistema operativo e a un piccolo database didattico su porte, protocolli e subnetting.

Scheda pubblica M8ven: https://m8ven.ai/mcp/luidib29/network-plus-mcp  
Sito di studio collegato: https://networklabitalia.networklabitalia.workers.dev/?utm_source=github&utm_medium=readme&utm_campaign=network-plus-mcp

## 🛠️ I 10 strumenti

1. **`ping_host`** *(Livello 3 - ICMP)*: verifica raggiungibilità, latenza e perdita pacchetti.
2. **`dns_lookup`** *(Livello 7 - DNS)*: risolve un nome di dominio in indirizzi IP.
3. **`check_arp_table`** *(Livello 2/3 - ARP)*: legge la cache ARP/neighbor locale (associazioni IP ↔ MAC).
4. **`check_tcp_port`** *(Livello 4 - TCP)*: verifica se una porta TCP accetta connessioni.
5. **`subnet_calculator`** *(Livello 3 - IPv4)*: calcola Network ID, Broadcast, Subnet Mask, Wildcard e host utilizzabili da notazione CIDR.
6. **`check_active_connections`** *(Livello 4/5 - connessioni)*: mostra porte in ascolto (`LISTENING`) e connessioni attive (`ESTABLISHED`).
7. **`trace_route`** *(Livello 3 - Routing)*: traccia gli hop verso una destinazione.
8. **`get_network_config`** *(Configurazione IP)*: mostra la configurazione delle interfacce di rete.
9. **`lookup_port_or_protocol`** *(Didattica Network+)*: dizionario rapido di porte, trasporti TCP/UDP e sicurezza.
10. **`quiz_network_ports`** *(Didattica Network+)*: estrae dati per una domanda di ripasso su porte e protocolli.

## 🚀 Provalo in 2 minuti

Requisiti: Python 3.10 o superiore.

```bash
git clone https://github.com/Luidib29/network-plus-mcp.git
cd network-plus-mcp
python -m venv venv
```

Attiva l'ambiente virtuale:

```powershell
# Windows PowerShell
.\venv\Scripts\Activate.ps1
```

```bash
# Linux o macOS
source venv/bin/activate
```

Installa le dipendenze e avvia il server:

```bash
pip install -r requirements.txt
python server.py
```

In alternativa, dopo l'installazione del pacchetto locale:

```bash
pip install -e .
network-plus-mcp
```

## ⚙️ Configurazione su Claude Desktop

### Windows

Aggiungi questo blocco al file `claude_desktop_config.json`, sostituendo il percorso con quello reale del progetto:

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

### Linux o macOS

```json
{
  "mcpServers": {
    "network-plus-troubleshooter": {
      "command": "/percorso/al/progetto/venv/bin/python",
      "args": [
        "/percorso/al/progetto/server.py"
      ]
    }
  }
}
```

## 💬 Esempi di domande per l'AI

- "Fai ping a 8.8.8.8 con 4 pacchetti e dimmi se ci sono perdite."
- "La porta 443 di esempio.it è aperta?"
- "Calcola la subnet 192.168.1.10/27: rete, broadcast e host utilizzabili."
- "Mostrami le porte in ascolto sul mio computer."
- "Fammi una domanda quiz su porte e protocolli Network+."

## 🔐 Sicurezza e limiti onesti

- Gli strumenti che lanciano comandi di sistema (`ping`, `nslookup`, `arp`, `netstat`/`ss`, `tracert`/`traceroute`, `ipconfig`/`ip`/`ifconfig`) sono marcati come **non read-only puri** nelle annotazioni MCP: non modificano la rete, ma eseguono programmi del sistema operativo.
- I 4 strumenti di lettura pura restano marcati read-only: controllo porta TCP, calcolatore subnet, dizionario porte/protocolli e quiz.
- I target vengono validati per ridurre il rischio di command injection.
- Alcuni strumenti leggono informazioni della rete locale. In ambienti limitati o sandbox, un comando può mancare: in quel caso il server restituisce un messaggio leggibile invece di rompersi.
- Su Linux/macOS vengono usati comandi equivalenti quando disponibili (`ping -c`, `traceroute`, `ip addr`, `ss`, `ip neigh`). Alcune informazioni, come il processo associato a una porta, possono richiedere permessi più alti o non essere visibili.
- Questo server aiuta studio e diagnostica di base: non sostituisce strumenti professionali di analisi di rete e non deve essere usato per scansioni non autorizzate.

## ✅ Test

```bash
python -m unittest test_server -v
```

I test coprono tutti i 10 strumenti. Gli strumenti che lanciano comandi di sistema sono provati con risposte simulate, inclusi scelta del comando per sistema operativo, comando mancante e timeout.

## 📄 Licenza

MIT. Vedi il file `LICENSE`.
