# openmediavault-duplicatefinder

Plugin per **OpenMediaVault (6 / 7 / 8)** che si integra nell'interfaccia Workbench e permette di cercare, monitorare in background, notificare e rimuovere in sicurezza i file duplicati su uno o più percorsi del filesystem Linux.

## Funzionalità principali

1. **Selezione multipla percorsi Linux e algoritmi**
   - Sfoglia direttamente il filesystem Linux (`/`, `/srv`, `/mnt`, `/media`, `/home`) o usa gli **accessi rapidi** alle **Cartelle Condivise** e ai **Punti di Montaggio** di OpenMediaVault.
   - È possibile aggiungere uno o più percorsi contemporaneamente (con avviso automatico in caso di directory annidate).
   - **9 algoritmi selezionabili da interfaccia grafica**:
     | Algoritmo | ID | Velocità | Garanzia |
     |---|---|---|---|
     | **Dimensione + Hash Parziale + SHA-256** *(Consigliato)* | `size_partial_sha256` | Veloce | Crittografica (100%) |
     | **BLAKE2b Completo** | `blake2b` | Veloce | Crittografica (100%) |
     | **SHA-256 Completo** | `sha256` | Media | Crittografica (100%) |
     | **SHA-512 Completo** | `sha512` | Media | Massima (512-bit) |
     | **MD5 Completo** | `md5` | Veloce | Alta (legacy) |
     | **SHA-1 Completo** | `sha1` | Media | Alta (legacy) |
     | **Confronto Byte-per-Byte Esatto** | `byte_by_byte` | Lenta su molti file | Assoluta (bit-a-bit) |
     | **Solo Dimensione + Hash Parziale** | `partial_only` | Molto veloce | Euristica (possibili falsi positivi) |
     | **Solo Nome file + Dimensione** | `name_size` | Istantanea | Bassa (nessuna lettura contenuto) |
   - Opzioni avanzate: dimensione min/max, esclusioni glob, inclusione file nascosti, gestione hardlink, limite stesso filesystem, **doppia verifica byte-per-byte**, symlink.

2. **Esecuzione in background con percentuale di progresso**
   - La scansione viene avviata come processo worker distaccato (`start_new_session=True`), salvando lo stato in modo atomico in `/var/lib/openmediavault-duplicatefinder/`.
   - Mostra **percentuale di avanzamento**, fase corrente, file analizzati, candidati, velocità (MB/s), tempo residuo stimato (ETA), file corrente, gruppi e spazio recuperabile.
   - Puoi chiudere la pagina o continuare a usare normalmente OpenMediaVault: al rientro ritrovi il progresso aggiornato e puoi annullare la scansione in qualsiasi momento.

3. **Notifiche al completamento e gestione duplicati**
   - Al termine della scansione viene salvata una **notifica persistente** nel centro notifiche interno, mostrato un **toast** e (se abilitate) una **notifica desktop del browser**.
   - Pagina **Risultati Duplicati** con gruppi ordinabili e filtrabili (ricerca, directory, solo gruppi a rischio).
   - Selezione manuale tramite checkbox, selezione multipla smart (*Mantieni più vecchio*, *Mantieni più recente*, *Mantieni percorso più corto*), e pulsante diretto **"Seleziona files in questa directory"** sia su ogni riga sia tramite la finestra dedicata *"Seleziona file per directory…"*.

4. **Calcolo spazio liberato e protezione contro la cancellazione di tutte le copie**
   - Barra inferiore sempre visibile con **numero di file selezionati** e **spazio totale che sarà liberato** (con gestione corretta degli hardlink).
   - **Avviso critico immediato** (sia in interfaccia grafica **sia** lato server!) se in uno o più gruppi hai selezionato **tutte le copie** del file anziché solo i duplicati.
   - In quel caso devi scegliere esplicitamente tra:
     1. **Deselezionare una copia manualmente** (il filtro mostra subito i gruppi a rischio),
     2. **Mantenere automaticamente 1 copia per gruppo**, oppure
     3. **Accettare consapevolmente** (spuntando la casella di conferma) l'eliminazione definitiva di tutte le copie identiche.

## Struttura del progetto

```text
openmediavault-duplicatefinder/
├── usr/
│   ├── bin/omv-duplicatefinder
│   ├── lib/openmediavault-duplicatefinder/omv_dedup_engine.py
│   └── share/openmediavault/
│       ├── datamodels/rpc.duplicatefinder.json
│       ├── engined/rpc/duplicatefinder.inc
│       └── workbench/
│           ├── navigation.d/services.duplicatefinder.yaml
│           ├── route.d/services.duplicatefinder.yaml
│           └── component.d/
│               ├── omv-services-duplicatefinder-tabs-page.yaml
│               ├── omv-services-duplicatefinder-overview-page.yaml
│               └── omv-services-duplicatefinder-history-datatable-page.yaml
├── etc/nginx/openmediavault-webgui.d/openmediavault-duplicatefinder.conf
├── var/www/openmediavault-duplicatefinder/
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── debian/
│   ├── control, rules, install, postinst, postrm, changelog, copyright
│   └── source/format
├── build-deb.sh
└── tests/
    ├── test_engine.py
    └── dev_server.py
```

## Compilazione e installazione su OpenMediaVault

Copia la cartella `openmediavault-duplicatefinder` sul tuo server OpenMediaVault (o su una macchina Debian) ed esegui:

```bash
cd openmediavault-duplicatefinder
chmod +x build-deb.sh
./build-deb.sh
sudo dpkg -i openmediavault-duplicatefinder_1.4.0_all.deb
sudo apt-get install -f
```

Dopo l'installazione:
1. Ricarica la pagina web di OpenMediaVault (Ctrl+F5).
2. Vai nel menu laterale **Servizi → Ricerca Duplicati**.
3. Clicca **Apri Interfaccia Completa** (raggiungibile anche direttamente su `http://<ip-omv>/duplicatefinder/`, sulla stessa origine e sessione autenticata di OMV).

### Disinstallazione

```bash
sudo apt-get remove openmediavault-duplicatefinder
# Oppure per rimuovere anche cronologia e notifiche:
sudo apt-get purge openmediavault-duplicatefinder
```

## Test locali (sviluppo)

Eseguire i test automatici del motore Python:

```bash
python3 -m unittest tests/test_engine.py -v
```

Avviare un'anteprima locale dell'interfaccia web collegata al motore reale:

```bash
python3 tests/dev_server.py --port 8089
```

Apri quindi `http://127.0.0.1:8089/duplicatefinder/`.

## Proprietà intellettuale, Copyright e Licenza Open Source

- **Autore e Proprietà Intellettuale**: Armando Novara
- **Copyright**: © 2026 Armando Novara
- **Licenza**: Distribuito come software Open Source sotto licenza **GNU General Public License v3.0 o successiva (GPLv3+)** — vedi [LICENSE](LICENSE).

## Supporto Multilingua e aggiunta nuove lingue

Il plugin supporta nativamente **Inglese, Italiano, Tedesco e Francese** seguendo la stessa logica di OpenMediaVault:
1. **OMV Workbench (`Servizi → Ricerca Duplicati`)**: usa file standard GNU gettext `.po` in `/usr/share/openmediavault/locale/<lingua>/openmediavault-duplicatefinder.po` (con template `.pot` incluso), compilati automaticamente da `omv-mkworkbench i18n`.
2. **Web UI (`/duplicatefinder/` e porta dedicata)**: carica i file esterni JSON in `/var/www/openmediavault-duplicatefinder/i18n/` (`languages.json`, `en.json`, `it.json`, `de.json`, `fr.json`) e rileva automaticamente la lingua impostata in OpenMediaVault (`localStorage.locale`) o dal browser.

Per aggiungere una nuova lingua (es. Spagnolo `es_ES`):
1. Copia `usr/share/openmediavault/locale/openmediavault-duplicatefinder.pot` in `usr/share/openmediavault/locale/es_ES/openmediavault-duplicatefinder.po` e traduci i `msgstr`, poi esegui `sudo omv-mkworkbench i18n`.
2. Copia `var/www/openmediavault-duplicatefinder/i18n/en.json` in `es.json`, traducilo e aggiungi la voce `es` in `i18n/languages.json`.
