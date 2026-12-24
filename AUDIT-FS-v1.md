# fsguard 1.0 – Nachprüfung Dateisystem und Betriebssystem

| | |
|---|---|
| Ziel | `<repo>`, Branch `fix/v1-integration`, Commit `06673026825bad0ba707c874ebc0af790aa2fc7a` (Draft-PR #7 nach `fix/audit-v1`); 70 Commits und 246 Dateien seit `v0.1.0` |
| Bereich | Pfade, Links, Races (Dateisystem- und Betriebssystemseite), wie im ersten Audit (`AUDIT-FS.md`, v0.1.0). Policy-Logik und API prüft der zweite Auditor. |
| Datum | 24.12.2026 |
| Live getestet | Windows 11 ARM64 (NTFS, ohne Admin, ohne Symlink-Recht) lokal; auf GitHub Actions Windows x64 (Admin, Symlinks), Ubuntu 24.04 x64 (Kernel 7.0, ext4, zusätzlich ext4-casefold und vfat), macOS arm64 (APFS, Darwin 25.6) – jeweils alle sechs Sprachen |
| Werkzeuge | Branch `audit/fs-v1-reverify`, Ordner `audit/v1/` (Vektoren, PoCs, Proben, Workflows, CI-Ergebnisse) |

Alle Angriffe liefen in eigenen Sandbox-Ordnern unter dem System-Temp-Ordner
(`fsguard-system-*`, `fsguard-audit-*`, auf GitHub zusätzlich `/mnt/cf/t` und `/mnt/fat/t`); jedes
„außerhalb“ ist ein Köder in derselben Sandbox. fsguard selbst wurde nicht verändert; auf dem
Audit-Branch kamen nur Prüfwerkzeuge dazu (ein `relink`-Modus des Angreifers in
`conformance/system/attackers.py` und Schadensproben, siehe Abschnitt 6).

## 1. Urteil

**Release-fähig: Ja.** Auf Windows gibt es keine offene Lücke, alle ursprünglichen Befunde sind
behoben, und die einzige auf Linux/macOS gemessene Ausnutzbarkeit ist die in §8 dokumentierte
Hard-Link-Grenze (N-01). Die bestätige ich, aber §8 beschreibt ihre Voraussetzungen unvollständig,
und sie ist kleiner zu machen als dort angenommen: Auf Linux lässt sie sich schließen (gemessen),
auf macOS durch den Identitätsvergleich, den Node.js schon macht, stark verkleinern. Empfehlung:
den Text in §8 vor dem Tag ergänzen (wenige Sätze), die Härtung aus N-01 mit 1.0.1 – oder vorher,
falls ein Projekt auf Linux oder macOS Roots hat, in die ein fremder Prozess schreiben darf.

- Alle elf ursprünglichen Befunde (F-01 bis F-11) sind behoben, auf den Plattformen, auf denen sie
  auftraten, mit den ursprünglichen Vektoren nachgeprüft (Abschnitt 3). Die sieben Hinweise sind
  behoben oder wie vereinbart dokumentiert.
- **Windows:** keine offene Lücke. Der Hard-Link-Fix (kein `FILE_SHARE_DELETE` bei
  In-place-Änderungen, Node.js `UV_FS_O_EXLOCK`) hält in allen sechs Sprachen, auch gegen die neue
  Angreifervariante „entfernen und sofort wieder verlinken“: 0 Treffer in 20 Hard-Link-Vektoren ×
  6 Sprachen × 300 Iterationen auf ARM64 und auf x64. Die NTFS-Annahmen der Spezifikation habe ich
  mit einer eigenen Probe bestätigt.
- **Linux/macOS:** das dokumentierte Hard-Link-Fenster ist real und in allen sechs Sprachen
  ausnutzbar (N-01). Der Node-Ansatz (Handle-Identität gegen die Entscheidung prüfen) senkt die
  Quote auf Linux um ein bis zwei Größenordnungen, auf macOS gab es mit Node keinen Treffer; die
  anderen fünf sollten ihn übernehmen. Auf Linux schließt eine Verzeichnissperre plus
  `/proc`-Namenscheck das Fenster ganz (0 von 1 430 476 Versuchen der Probe).
- Node.js: die dokumentierte macOS-Grenze für Namespace-Operationen (D12, 19 erwartete Fehler)
  bestätigt; Linux ist durch `/proc/self/fd` race-frei, Windows durch Pin-Dateien geschützt
  (0 Treffer bei 300 Iterationen je Vektor). Zwei kleinere Node-Punkte (N-02, N-03).

| ID | Schwere | Sprachen / Plattform | Kurzbeschreibung |
|---|---|---|---|
| N-01 | mittel (dokumentiert) | alle sechs / Linux, macOS | Hard-Link-Fenster bei In-place-Änderungen bestätigt: alle sechs schreiben per Race in eine Datei außerhalb, Node.js selten (Linux 7 Treffer in 51 600 Versuchen, macOS 0 in 39 600), die anderen fünf oft (in einzelnen Vektoren bis 18 % je Versuch). §8 nennt nicht alle Voraussetzungen; auf Linux ist das Fenster schließbar. |
| N-02 | niedrig | Node.js / Windows | `UV_FS_O_EXLOCK`: Jeder andere offene Handle auf die Datei (Log-Viewer, `tail -f`, ein zweiter Prozess, auch nur lesend) lässt `append`, `write` mit `atomic: false` und `open` in Schreibmodi mit `io-error` scheitern; die README beschreibt nur die Gegenrichtung, ihr Rat hilft dagegen nicht. |
| N-03 | niedrig | Node.js / alle | Backup auf eine Datei-Root legt eine Temp-Datei (und unter Windows Pin-Dateien) im Ordner **außerhalb** der Roots an, statt in place zu schreiben wie die anderen fünf; in einem nicht beschreibbaren Ordner scheitert das Backup. |
| N-04 | Hinweis | Spezifikation | Kleinere Textpunkte: §8 nennt Node-Namespace-Operationen pauschal „checked“, obwohl sie auf Linux race-frei und auf Windows gepinnt sind; §10.3 sagt „Backup wird atomar geschrieben“, §8 zählt Backups auf Datei-Roots zu den In-place-Änderungen. |

## 2. Neue Befunde

### N-01 (mittel, dokumentierte Grenze) – Hard-Link-Fenster auf POSIX betrifft alle sechs Sprachen

**Was die Spezifikation sagt.** §8 „Hard links on POSIX“: Ein Prozess legt einen Hard Link auf eine
Datei außerhalb in einen Root, wartet, bis der Guard sie geöffnet hat, und entfernt den Link, bevor
die Linkzahl gelesen wird; „This is a documented limit of every implementation“. Darunter vier
Voraussetzungen. Die Node-README sagt ebenso „On Linux and macOS the window stays a documented
limit“.

**Gemessen.** Neue Vektoren `system/audit-v1/hardlink-unlink-posix/*` (die sechs Windows-Vektoren
`system/race-extra/hardlink-unlink/*` auf Linux/macOS) und `system/audit-v1/hardlink-relink/*` (der
Angreifer entfernt den Link nach dem Öffnen und legt ihn sofort wieder an, damit eine
`lstat`-Identitätsprüfung des Namens wieder die geöffnete Datei sieht). Angegriffen: `append`,
`write` mit `atomic: false`, `open` `r+`/`w`/`a`, Backup auf eine Datei-Root. Treffer = Iterationen,
nach denen der Köder verändert war (Summe über die 12 Vektoren):

| Plattform, Iterationen je Vektor | Rust | Python | Node.js | C++ | Dart | C# |
|---|---|---|---|---|---|---|
| Linux, 1 000 (Lauf 51594941374) | 57 | 108 | 0 | 82 | 75 | 310 |
| Linux, 3 000, nur Node (Lauf 51596209853) | – | – | 4 | – | – | – |
| macOS, 3 000, nur Node (Lauf 51596209853) | – | – | 0 | – | – | – |
| Linux, 300 (Lauf 51593709815) | 2 | 61 | 3 | 2 | 15 | 37 |
| macOS, 300 (Lauf 51593709815) | 231 | 31 | 0 | 148 | 19 | 23 |
| Windows ARM64 und x64, 300 | 0 | 0 | 0 | 0 | 0 | 0 |

Die Schadensproben zeigen echte Schreibzugriffe des Opfers: der Köder enthält danach `DECOYPWNED`
(append), `PWNED` (in-place write, `r+`, `w`) oder `INSIDE` (der alte Inhalt, den das Backup
kopiert). Höchste Einzelquoten: C# Linux 5 % (`write-backup-file-root`, 51/1 000), Rust macOS
18 % (`hardlink-relink/open-w`, 54/300). Node.js zusammen: Linux 7 Treffer in 51 600 Versuchen,
macOS 0 in 39 600.

Deterministisch (instrumentierter Ablauf, `audit/v1/poc/python_hardlink_unlink.py`): Python schreibt
auf Linux und macOS in allen fünf Fällen in die Datei außerhalb (`append`, `write atomic=False`,
`open r+/a/w`). Derselbe Ablauf gegen Node.js (`audit/v1/poc/node_hardlink_relink.cjs`, mit
Wieder-Verlinken) endet auf Linux und macOS mit `race-detected`, auf Windows mit `hard-link`
(Entfernen scheitert mit `EBUSY`).

**Warum Node.js seltener getroffen wird und trotzdem getroffen wird.** Node vergleicht nach dem
Öffnen die Identität des Handles mit der Identität aus der Entscheidung (`checkHandle(…, expected)`)
und legt fehlende Dateien nur mit `O_CREAT | O_EXCL` an. Die Entscheidung lehnt bei Linkzahl > 1
ab. Der Angreifer muss also schon beim `lstat` der Entscheidung gewinnen. Das geht, weil `lstat`
den Namen auflöst und die Attribute erst danach liest: Ein `unlink` dazwischen liefert die
Identität der Datei außerhalb mit Linkzahl 1. Die Probe `audit/v1/probes/posix_hardlink_name_check.py`
(Angreifer verlinkt und entfernt in einer Schleife) misst auf Linux in 4 bis 20 % der
erfolgreichen `lstat`-Aufrufe genau das. Danach muss er beim Öffnen ein zweites Mal gewinnen. Die anderen fünf
vergleichen das Handle nicht mit der Entscheidung (Rust `sys/unix.rs` `open_in`, Python
`_posix.py` `Dir.open`, ebenso C++, Dart, C#: nur `nlink > 1` auf dem Handle), dort reicht ein
gewonnenes Race; Rust öffnet bei `Create::IfMissing` zudem erst ohne `O_EXCL` und nimmt eine
inzwischen aufgetauchte Datei ohne Prüfung.

**Gibt es einen vollständigen Schutz auf POSIX?** Auf Linux ja; die Probe zeigt, welche Regel was
abfängt (Köder = geöffnete Datei ist die Datei außerhalb und wird angenommen):

| Regel nach dem Öffnen (Linux, Lauf 51597984194, 4 s / 20 s Schleife) | angenommene Köder |
|---|---|
| Linkzahl 1 auf dem Handle (Regel aller sechs) | 151 573 / 713 554 |
| und `lstat(name)` hat die Identität des Handles (Node.js auf macOS und Windows) | 27 090 / 217 006 |
| und `readlink(/proc/self/fd/N)` ist noch der Name im Root, nicht „(deleted)“ | 127 / 81 |
| und dazwischen eine Verzeichnissperre (`unlinkat` eines fehlenden Namens im Elternordner) | 0 / 0 |

Der `/proc`-Namenscheck allein reicht nicht, weil `unlink` die Linkzahl im Inode senkt, bevor der
Name aus dem Cache verschwindet (`vfs_unlink` ruft `->unlink` vor `d_delete` auf). Ein `unlinkat`
eines nicht vorhandenen Namens relativ zum Elternordner nimmt dieselbe Verzeichnissperre wie jedes
`unlink` dort und wartet damit, bis ein schon begonnenes Entfernen auch den Namen gelöscht hat.
Mit dieser Sperre zwischen Linkzahl und `/proc`-Namen nahm die Probe in vier Läufen (je 4 s und
20 s in den Läufen 51597984194 und 51600014396, zusammen 1 430 476 Öffnungen mit Linkzahl 1, davon
217, die den Namenscheck allein getäuscht hätten) **keinen einzigen** Köder an. Auf Linux ist das Fenster damit schließbar,
solange `/proc` eingehängt ist (sonst fail-closed oder heutiges Verhalten). Auf macOS liefert
`fcntl(F_GETPATH)` `ENOENT`, sobald der Name, über den die Datei geöffnet wurde, entfernt ist (in
Lauf 51597984194 beobachtet); ein entsprechender Namenscheck ist also möglich, ob er dort eine
Sperre braucht und das Fenster ganz schließt, ist nicht gemessen (der macOS-Job von Lauf
51600014396 stand bei Abgabe noch in der Warteschlange). Praktisch hielt auf macOS schon Nodes
doppelte Prüfung (Identität aus der Entscheidung und `lstat` nach dem `fstat`): 0 Treffer in
39 600 Versuchen.

**Voraussetzungen in §8 – richtig, aber unvollständig.**

- Richtig: Der Angreifer muss den Hard Link anlegen dürfen (Linux `fs.protected_hardlinks=1`: nur
  eigene oder les- und schreibbare Dateien; macOS ohne Einschränkung), ihn wieder entfernen dürfen
  (Sticky-Bit), das Opfer muss die Datei außerhalb schreiben dürfen, und die Operation muss in place
  ändern. Atomares `write` ist nicht betroffen (bestätigt: `system/race/file-hardlink/write-atomic`
  und `copy-dst` ohne Treffer).
- Fehlt: **dasselbe Dateisystem** (Hard Links gehen nicht über Mount-Grenzen, auf Linux auch nicht
  zwischen zwei Mounts desselben Dateisystems: `EXDEV`). Die Ziele liegen also auf dem Volume des
  Roots, auf macOS typischerweise das Daten-Volume mit allen Home-Ordnern.
- Fehlt: Der Angreifer braucht **Schreib- und Suchrecht im Ordner innerhalb des Roots** und
  Suchrecht auf dem Pfad zur Zieldatei. Ohne fremdes Schreibrecht im Root gibt es keinen Angreifer.
- Fehlt als Einordnung: Mit `protected_hardlinks=1` gewinnt der Angreifer nichts über seine eigenen
  Rechte hinaus (er kann nur Dateien verlinken, die er selbst schreiben darf oder besitzt; eine
  eigene Datei kann er auch direkt in den Root legen). Wirkliche Rechteausweitung gibt es auf macOS
  und auf Linux mit `protected_hardlinks=0`. Der Kernel-Standard ist 0; erst systemd setzt 1
  (`sysctl.d/50-default.conf`). Systeme ohne diese Einstellung (minimale und eingebettete Systeme)
  und Container auf solchen Hosts (der Wert ist nicht pro Namespace) sind voll betroffen.
- „Every implementation“ stimmt, auch für Node.js (seltener, siehe oben).

**Empfehlung.** Vor dem Tag: §8 um die fehlenden Voraussetzungen, die
`protected_hardlinks`-Einordnung und die gemessene Größenordnung ergänzen. Für 1.0.1: in Rust,
Python, C++, Dart und C# wie in Node die Identität (`st_dev`, `st_ino`) des geöffneten Handles mit
der Entscheidung vergleichen (`race-detected` bei Abweichung) und fehlende Dateien nur mit
`O_CREAT | O_EXCL` anlegen, ohne Rückfall auf ein Öffnen ohne Prüfung; auf Linux zusätzlich nach
dem Lesen der Linkzahl die Verzeichnissperre nehmen und den Namen des Handles über
`/proc/self/fd/<fd>` gegen den erwarteten Pfad prüfen (in allen sechs, auch Node), womit das
Fenster auf Linux geschlossen wäre und §8 die Grenze auf macOS und andere POSIX-Systeme
beschränken kann. Die Vektoren
`audit/v1/vectors/hardlink-v1.json` können dafür in `conformance/system` übernommen werden.

**Nachbau.**

```
python conformance/system/build.py --jobs 4
python conformance/system/run.py --filter . audit/v1/vectors/hardlink-v1.json      # Linux/macOS
python audit/v1/poc/python_hardlink_unlink.py                                       # Linux/macOS
python audit/v1/probes/posix_hardlink_name_check.py                                 # Linux/macOS
```

### N-02 (niedrig) – Node.js/Windows: EXLOCK blockiert auch das Schreiben, sobald ein anderer liest

`UV_FS_O_EXLOCK` öffnet mit Share-Modus 0. Windows prüft die Freigabe in beide Richtungen: Nicht
nur können andere die Datei nicht öffnen, solange Node schreibt (das dokumentiert die README),
sondern **Node kann sie nicht zum Schreiben öffnen, solange irgendein anderer Handle offen ist** –
auch ein rein lesender mit voller Freigabe. Probe `audit/v1/probes/node_exlock_reader.cjs`:

```
appendSync while another handle reads the file: io-error (resource busy or locked)
writeSync atomic:false while another handle reads: io-error (resource busy or locked)
appendSync while another process has the file open: io-error (resource busy or locked)
appendSync after the reader closed: ok
```

Folgen: Ein Log, das ein Viewer offen hält (`Get-Content -Wait`, `tail -f`, BareTail, ein Editor mit
Dateiüberwachung), lässt jedes `appendSync` scheitern; der README-Rat „append per entry … if others
need to read the file meanwhile“ hilft dann gerade nicht. Jeder Prozess mit Leserecht kann die
In-place-Schreibvorgänge eines Node-Programms dauerhaft verhindern (Verfügbarkeit, keine
Vertraulichkeit). Es gibt keinen Wiederholungsversuch bei `EBUSY`. Virenscanner störten nicht:
3 000 Appends ohne Fehler (`node_exlock_loop.cjs`), weil Defender im Kernel ohne Freigabeprüfung
öffnet. Die anderen fünf Sprachen sind nicht betroffen (Freigabe Lesen|Schreiben, nur
`DELETE`-Handles anderer blockieren).

Der Fix selbst ist nötig und wirksam: Ohne die Sperre könnte der Angreifer auch bei Node auf Windows
das Fenster wie in N-01 doppelt gewinnen. **Empfehlung:** README und §8 um die Gegenrichtung
ergänzen („solange ein anderer Prozess die Datei offen hat, scheitert …“) und für Dateien, die
andere mitlesen, atomares Schreiben empfehlen; optional ein kurzer Wiederholungsversuch bei
`EBUSY`.

### N-03 (niedrig) – Node.js: Backup auf eine Datei-Root schreibt neben die Root

Policy mit zwei Datei-Roots `A/f.txt` und `A/f.txt.bak`, `A` selbst ist keine Root.
`writeSync(A/f.txt, …, { backup: true })` erzeugt in Node.js `A/.f.txt.bak.fsguard-<zufall>.tmp`
und benennt sie auf `A/f.txt.bak` um; auf Windows entstehen zusätzlich `A/.fsguard-pin-*.tmp`
(`audit/v1/probes/node_file_root_backup.cjs`). Die anderen fünf schreiben das Backup in place, wie
§8 es für „backups and copies into a file root“ vorsieht. Vektor
`system/audit-v1/file-root-backup/folder-not-writable` (Ordner `A` mit `0555`): Rust, Python, C++,
Dart, C# `ok`, Node `io-error: EACCES` (Linux, Lauf 51597246968; macOS ebenso, Lauf 51597984194). Kein Ausbruch (der Name ist zufällig, `O_EXCL`, landet auf
dem erlaubten Pfad), aber ein Schreibzugriff in einen Ordner außerhalb der Roots, eine bei Absturz
liegenbleibende Temp-Datei dort, und die Identität der Datei-Root ändert sich bei jedem Backup
(Folgeoperationen auf beide Roots funktionierten in der Probe weiter).
**Empfehlung:** Node wie die anderen in place schreiben lassen; §10.3 klarstellen (N-04).

### N-04 (Hinweis) – Textpunkte

- §8 „Node.js … only checked for namespace operations“: stimmt nur für macOS. Auf Linux arbeitet
  Node über `/proc/self/fd/<fd>/<name>` (race-frei, 0 Treffer in allen Race-Vektoren der Suite bei
  300 Iterationen), auf Windows mit Pin-Dateien (ebenso 0 Treffer). Die README beschreibt das richtig; §8 sollte es auch tun,
  sonst schreckt die Spezifikation von Node auf Linux unnötig ab.
- §10.3 „The backup is written atomically“ ohne Ausnahme, §8 zählt Backups auf Datei-Roots zu den
  In-place-Änderungen (siehe N-03).
- §8 Windows: „other names of the file can still be removed, which only leaves the file with its
  name inside the root“ – stimmt (Probe `audit/v1/probes/ntfs_share_delete_probe.py`). Zur
  Vollständigkeit: Der Angreifer kann den äußeren Namen während der Operation entfernen und danach
  per `CreateHardLink` auf die offene Datei neu anlegen (die Probe zeigt, dass das geht). Das
  verlangt Lösch- und Anlegerecht am äußeren Ort und ist gleichwertig damit, die Datei in den Root
  und wieder hinaus zu verschieben – keine neue Fähigkeit. Ein Satz dazu würde Rückfragen ersparen.

## 3. Ursprüngliche Befunde

| ID | Status | Nachweis |
|---|---|---|
| F-01 Node: Volume-GUID-Mount-Point als Ordner | **behoben** (D3) | Alte Vektoren `audit-fs/win/volume-guid-junction-in-tree`, `-contents-only` und `system/win/volume-guid-*`: PASS in allen sechs Sprachen, Windows ARM64 lokal und x64 CI |
| F-02 Node: `toLowerCase`-Abgleich, Kelvin-Zeichen | **behoben** (D1) | Alte Vektoren `case-sensitive-sibling-*`, `kelvin-sign-*`: PASS, ARM64 und x64 |
| F-03 alle: case-insensitive Dateisysteme Linux | **behoben** (D1) | ext4-casefold 114 PASS, vfat 108 PASS, 0 FAIL (Repo-Vektoren plus alle alten `casefold/*`-Vektoren) |
| F-04 Node: Namespace-Races | **behoben auf Linux und Windows, dokumentiert auf macOS** (D12) | Linux 0 Treffer in allen Race-Vektoren der Suite bei 300 Iterationen (vorher bis 38 %), instrumentierter PoC sicher; Windows 0 Treffer (ARM64 150, x64 300 Iterationen), instrumentierter PoC: Pin blockiert den Tausch; macOS: 19 erwartete Fehler, erster Treffer nach 88 bis 2 257 Versuchen, 7 der 19 in 3 000 Versuchen gar nicht |
| F-05 Python/C#/Dart: Hard-Link-Prüfung nur bei der Entscheidung | **behoben** (D8); Rest siehe N-01 | `system/race/file-hardlink/*` 0 Treffer auf allen drei Plattformen; Windows auch mit Entfernen und Wieder-Verlinken 0 Treffer; die Entfernen-Variante auf POSIX ist N-01 |
| F-06 alle: Deny ohne Unicode-Normalisierung | **behoben** (D7) | `casefold/nfd-*` ext4 und vfat PASS; alte macOS-Vektoren `nfd-deny`, `nfd-existing-deny`, `nfd-nested-root`, `case-insensitive-*` PASS |
| F-07 FIFOs blockieren, Gerätedateien gelesen | **behoben** (D9) | `system/posix/fifo-*`, `chardev-*`, `socket-*` PASS auf Linux und macOS; alte FIFO-Vektoren inkl. `fifo-decision-*` PASS |
| F-08 C++: atomares `write` setzt Rechte zurück | **behoben** (D10) | alter Vektor `atomic-write-keeps-mode` PASS Linux/macOS |
| F-09 Rust: Temp-Root `0755` | **behoben** (D10) | `system/posix/temp-modes` und alter `temp-modes` PASS |
| F-10 Backups/Kopien ohne Rechte | **behoben** (D10) | Tier 1 `v1/modes-copy-and-backup` (CI von PR #7 grün); nicht eigens nachgemessen |
| F-11 `\\?\UNC\.\`, `\\?\UNC\?\` | **behoben** (D11) | alter Vektor `unc-wrapped-device-namespace` PASS, ARM64 und x64 |
| H-01 falsches Objekt im Root | behoben (D1) | wie F-02 |
| H-02 Node-Artefakte bei `race-detected` | behoben (Code) | `discardCreated` entfernt eigene Einträge per Identität; nicht eigens nachgemessen |
| H-03 C++ Ziel-Elternordner | behoben (D13) | `dst-junction/*`, `dst-symlink/*` 0 Treffer, Windows ARM64 und x64 |
| H-04 atomares `write` ersetzt FIFO | behoben | `fifo-write-atomic-replaces` PASS (jetzt `special-file`) |
| H-05 macOS-Firmlinks uneinheitlich | behoben (D14) | alter Vektor `firmlink-and-private` PASS in allen sechs |
| H-06 Bind-Mounts | dokumentiert | `system/linux/bind-mount-in-tree` PASS |
| H-07 Windows-Races langsam | erledigt | Die neue Windows-Absicherung ist strukturell (Freigabemodi, Pins), nicht zeitabhängig; zusätzlich instrumentiert geprüft |

Zwei alte Vektoren erwarten jetzt bewusst etwas anderes; beide sind keine Lücke:
`audit-fs/win2/backup-name-is-link` (jetzt `link-in-path` statt Ersetzen, D16) und
`/proc/self/cwd/../../../..<S>/root/a.txt` (der Text wird lexikalisch zu einem Pfad im Root
aufgelöst und gelesen; der neue Vektor `system/posix/proc-self-root` erwartet das ebenso).

## 4. Geprüfte Änderungen

**Hard-Link-Fix Windows, Code.** In allen sechs Sprachen entfällt `FILE_SHARE_DELETE` genau dann,
wenn geschrieben oder angehängt wird: Rust `sys/windows.rs` (`create_shared`, `open_file`), C++
`platform_win.cpp` (`open_file`), Python `_win.py` (`Dir.open`, `SHARE_KEEP_NAME` außer bei
`O_RDONLY`), Dart `windows.dart` (`_shareKeepName` bei `write || append`), C# (`inPlace` bei
`Write|Append` ohne `ShareDelete`), Node `IN_PLACE` = `UV_FS_O_EXLOCK` für `r+`, `a`, `w`, `x` und
`openInPlace`. Lesepfade behalten die volle Freigabe. Die Temp-Dateien atomarer Schreibvorgänge
behalten sie ebenfalls oder werden vor dem Umbenennen geschlossen (Rust und C++ `write_atomic` mit
eigenem `CREATE_NEW`-Handle und Umbenennen über das Handle, C# mit `FileFlags.ShareDelete`, Python
schließt vor dem Umbenennen, Node ohne `IN_PLACE`). Die Linkzahl wird nach dem Öffnen und vor dem
ersten geänderten Byte geprüft; `w` kürzt erst danach. Der Fix wirkt live: Der Angreifer kam in den
Windows-Vektoren 160- bis 330-mal je Vektor zum Entfernen, das Entfernen wartete jeweils, bis das
Opfer fertig war.

**NTFS-Annahmen (§8).** Probe mit einem Handle ohne Löschfreigabe: Entfernen und Umbenennen des
geöffneten Namens scheitern (Fehler 32), das Entfernen eines anderen Hard-Link-Namens derselben
Datei gelingt, `CreateHardLink` eines neuen Namens gelingt, Lesen mit voller Freigabe gelingt,
Umbenennen des Elternordners scheitert (Fehler 5). Das deckt sich mit der Begründung in §8.

**Neue Angreifervariante (Auftrag).** „Link vor dem `fstat` entfernen, vor dem `lstat` wieder
anlegen“ ist als `relink`-Modus des Angreifers und als Vektorreihe `system/audit-v1/hardlink-relink/*`
umgesetzt, dazu deterministisch in `node_hardlink_relink.cjs`. Ergebnis: Node.js fängt sie ab
(`race-detected`), aber nicht wegen der `lstat`-Nachprüfung, sondern wegen des Vergleichs mit der
Identität aus der Entscheidung; auf Linux (`/proc/self/fd`, race-frei) macht Node gar keine
`lstat`-Nachprüfung. Auf Windows 0 Treffer in allen sechs Sprachen. Auf POSIX trifft sie alle wie
die einfache Variante (N-01).

**Weitere Punkte.** §1 und §8 widersprechen sich nicht; §1 verweist für die POSIX-Grenze korrekt auf
§8. Die Katalog-Kopien (Rust, Python, C++, C#) sind byteidentisch mit
`conformance/confinement/catalogue.json`; Dart und Node enthalten alle 72 Proben-IDs, die
`ads/streams`-Probe nutzt `${R}/stream-dir`. `temp_file`/`temp_dir` legen den Temp-Root bei Bedarf
an (`fsguard-<zufall>`, exklusiv, `0700`, Vektor `temp-modes` PASS). `expected-failures.json`
enthält nur die 19 Node-macOS-Einträge (D12); auf Linux und Windows gab es weder FAIL noch XPASS.

## 5. Nur durchdacht (nicht getestet)

- **Android, iOS (Dart):** gleicher POSIX-Code wie Linux/macOS, also N-01 wie dort. Android:
  `protected_hardlinks` ist gesetzt, und App-Daten sind pro App getrennt; fremdes Schreibrecht in
  einem Root gibt es praktisch nur in gemeinsamem Speicher (FUSE, keine Hard Links). iOS: Sandbox
  lässt keine fremden Dateien verlinken. Geringes Risiko.
- **FreeBSD/andere BSD:** keine `protected_hardlinks`-Entsprechung (außer
  `security.bsd.hardlink_check_uid/gid`, standardmäßig aus) → N-01 wie macOS.
- **Netzlaufwerke:** Auf SMB-Freigaben (z. B. Samba) löst der Server eigene Symlinks selbst auf
  („follow symlinks“); der Client sieht normale Ordner, kein Guard kann sie erkennen. Ein Root auf
  einer Freigabe ist nur so eng wie die Server-Einstellungen (`wide links = no` hält die Auflösung in
  der Freigabe). NFS: Inode-Nummern sind nicht immer stabil; Identitätsvergleiche können
  Fehlalarme (fail-closed) liefern. Der Rename-Schutz der Windows-Pins hängt beim SMB-Client vom
  Server ab.
- **ReFS:** 128-Bit-Datei-IDs; Implementierungen, die nur die 64-Bit-Indexnummer vergleichen
  (Node über libuv), könnten auf ReFS zwei Dateien verwechseln. Auf Windows ist der Hard-Link-Schutz
  aber nicht identitäts-, sondern freigabebasiert, daher ohne Folgen für N-01.
- **Linux arm64, macOS x64:** gleicher Code wie die gelaufenen Varianten, keine plattformspezifischen
  Abweichungen erkennbar; nicht gelaufen.

## 6. Testaufbau und Nachbau

Alles auf dem Branch `audit/fs-v1-reverify`, ausgehend von `fix/v1-integration` @ `0667302`:

- `conformance/system/attackers.py`: Modus `relink` (Link nach dem Entfernen sofort wieder anlegen)
  und Schadensproben (`samples`: Inhalt des Köders bei einem Treffer); `run.py` kennt die Schlüssel
  `relink` und `relink_hold_us`.
- `audit/v1/gen_hardlink_vectors.py` erzeugt `audit/v1/vectors/hardlink-v1.json` (12 Vektoren).
- `audit/v1/vectors/old-fs-*.json`: die Vektoren des ersten Audits mit `system/`-IDs.
- `audit/v1/vectors/file-root-backup.json`: N-03.
- `audit/v1/poc/`: `python_hardlink_unlink.py`, `node_hardlink_relink.cjs`,
  `node_instrumented_races.cjs` (der Namespace-PoC des ersten Audits gegen 1.0) mit Windows-Ausgaben.
- `audit/v1/probes/`: NTFS-Freigaben, POSIX-Namensprüfung, Node-EXLOCK, Node-Datei-Root-Backup.
- `.github/workflows/audit-fs-v1.yml` (alles, Linux/macOS/Windows, 300 Iterationen),
  `audit-fs-v1-focus.yml` (gesteuert über `audit/v1/focus.txt`: Iterationen, Filter, Sprachen) und
  `audit-fs-v1-probe.yml` (nur die POSIX-Probe).
- `audit/v1/ci/` und `audit/v1/local-windows/`: Logs und JSON-Ergebnisse aller Läufe dieses
  Berichts (lokale Pfade durch `%TEMP%` bzw. `<user>` ersetzt).

```
python conformance/system/build.py --jobs 4
python conformance/system/run.py                                   # Tier 2, Iterationen aus den Vektoren (300)
python conformance/system/run.py --filter . audit/v1/vectors/old-fs-windows.json audit/v1/vectors/old-fs-windows-2.json
python conformance/system/run.py --filter . audit/v1/vectors/old-fs-posix.json audit/v1/vectors/hardlink-v1.json audit/v1/vectors/file-root-backup.json
TMPDIR=/mnt/cf/t python conformance/system/run.py --casefold ext4 --filter . conformance/system/vectors/casefold.json audit/v1/vectors/old-fs-posix.json
```

## 7. Läufe

| Lauf | Plattform | Ergebnis |
|---|---|---|
| lokal | Windows 11 ARM64 | `windows.json` 66 PASS; alte Windows-Vektoren 186 PASS, 6 bewusst geändert; Hard-Link-Races (`file-hardlink`, `hardlink-unlink`, `hardlink-relink`) 120 PASS bei 300; Junction-Races (`dir`, `dst`, `trash`) 150 PASS bei 150, Symlink-Varianten mangels Recht übersprungen |
| 51593709815 | Ubuntu 24.04 x64 | Tier 2 426 PASS bei 300; casefold ext4 114, vfat 108 PASS; alte Vektoren 144 PASS, 6 bewusst geändert; `hardlink-v1` 22 FAIL (N-01) |
| 51593709815 | macOS arm64 | Tier 2 341 PASS, 19 XFAIL (D12); alte Vektoren 144 PASS; `hardlink-v1` 32 FAIL (N-01, Node 0) |
| 51593709815 | Windows x64 | Tier 2 348 PASS bei 300 (mit Symlink-Varianten); alte Vektoren 186 PASS, 6 bewusst geändert; `hardlink-relink` 36 PASS |
| 51594941374 | Ubuntu x64 | `hardlink-v1` bei 1 000, alle Sprachen, mit Schadensproben (Tabelle N-01) |
| 51596209853 | Ubuntu x64, macOS | `hardlink-v1` bei 3 000, nur Node: Linux 4 Treffer in 36 000 Versuchen, macOS 0 |
| 51597246968 | Ubuntu x64 | `file-root-backup`, alle Sprachen (N-03); erste Namensprobe ohne Sperre |
| 51597984194 | Ubuntu x64, macOS | Namensprobe mit Verzeichnissperre (Linux, N-01), `file-root-backup` nur Node (macOS, N-03) |
| 51600014396 | Ubuntu x64 (macOS-Job bei Abgabe noch in der Warteschlange) | Namensprobe allein, Linux |

Alle Läufe stammen vom Branch `audit/fs-v1-reverify`; ihre Logs und Ergebnisse liegen zusätzlich in
`audit/v1/ci/`. Der Branch bleibt bestehen, weil er diesen Bericht trägt; er wird nicht gemergt und
kann mit seinen Läufen gelöscht werden, sobald der Bericht nicht mehr gebraucht wird.
