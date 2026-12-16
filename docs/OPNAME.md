# Opname maken (clean-room stap 1, Team A)

Doel: vastleggen wat Design Space en je **eigen** machine uitwisselen, en
dat in eigen woorden beschrijven. Eerste vraag: is het verkeer versleuteld?
Zo ja, dan stopt dit traject en gaat de vraag terug naar de jurist.

Regels (zie ook `CLEAN-ROOM.md`):
* Alleen je eigen machine en je eigen account.
* Niets uit Design Space of de firmware kopiëren, ontleden of aanpassen.
  We kijken alleen naar wat er over de kabel of door de lucht gaat.
* Ruwe opnames bewaar je in `opnames/` (staat in `.gitignore`). Ze kunnen je
  ontwerpen en apparaat-id's bevatten. Niet delen met Team B.

## Explore 4 via USB (Windows)

1. Installeer [Wireshark](https://www.wireshark.org/download.html) en vink
   tijdens de installatie **USBPcap** aan. Herstart Windows.
2. Sluit de Explore 4 met USB aan en zet hem aan.
3. Open Wireshark, kies de interface `USBPcap1` (of 2/3; die met verkeer
   als je de machine aan/uit zet).
4. Start de opname, open Design Space, verbind met de machine en snij
   **één klein vierkant (20x20 mm) op printerpapier**. Stop de opname.
5. Filter op `usb.idVendor == 0x20d0` of op het apparaatnummer van de
   Cricut, en kies *Bestand → Gemarkeerde pakketten exporteren* als `.pcapng`
   in de map `opnames/`.

## Joy via Bluetooth (Android-telefoon)

Windows kan zelf geen Bluetooth-verkeer opnemen. Met een Android-telefoon wel:

1. Zet *Ontwikkelaarsopties* aan (7x tikken op Buildnummer).
2. Zet **Bluetooth HCI-snooplog inschakelen** aan. Zet Bluetooth uit en aan.
3. Snij met de Cricut-app één klein vierkant op de Joy.
4. Haal het log op: `adb bugreport bugreport.zip` en pak
   `FS/data/misc/bluetooth/logs/btsnoop_hci.log` uit (pad verschilt per
   toestel). Zet het in `opnames/`.
5. Zet de snooplog daarna weer uit.

## Analyseren

```
cargo run --bin cricut-capture -- analyse opnames/explore4.pcapng
cargo run --bin cricut-capture -- spec    opnames/explore4.pcapng opnames/spec-explore4.md
cargo run --bin cricut-capture -- export  opnames/explore4.pcapng opnames/explore4.jsonl
```

* `analyse`: tabel per kanaal en richting met aantal berichten, lengtes,
  entropie en een oordeel (*leesbare tekst*, *gestructureerd binair*,
  *lijkt versleuteld*).
* `spec`: Markdown-sjabloon met die feiten en lege secties die Team A in
  eigen woorden invult. Alleen deze ingevulde spec gaat naar Team B.
* `export`: elk bericht als één JSON-regel (tijd, richting, kanaal, hex).

Entropie boven ±7,5 bit per byte over honderden bytes betekent bijna zeker
versleuteling of compressie. Doe twee opnames met hetzelfde ontwerp: als
de bytes elke keer anders zijn, is dat nog een aanwijzing.

## Beperkingen

* Lange BLE-writes die over meerdere ACL-pakketten verdeeld zijn, worden
  niet samengevoegd (alleen het eerste deel telt).
* pcapng met een andere tijdresolutie dan microseconden geeft verkeerde
  tijden; de inhoud klopt wel.
* Alleen USB bulk/interrupt en BLE ATT (writes, notificaties, indicaties).
