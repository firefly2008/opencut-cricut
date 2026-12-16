# opencut-driver-cricut

Losse Cricut-driver voor [OpenCut](https://github.com/firefly2008/opencut).
Apart gehouden zodat OpenCut zelf vrij blijft van alles wat met het
gesloten Cricut-protocol te maken heeft.

**Status: skelet. Snijdt nog niet.** Cricut-fabrieksfirmware (Explore, Maker,
Joy) accepteert alleen versleutelde opdrachten. Deze crate levert daarvoor
geen codec, totdat een IT-jurist heeft gekeken (zie `docs/LEGAL.md`).

## Wat werkt

* Model herkennen aan Bluetooth-naam (`Explore4-6F75`, `Joy-E99F`) of
  USB-vendor-id `0x20D0`, zonder iets naar de machine te sturen.
* Modelprofielen: snijbreedte, matlengte, houders, USB/BLE.
* `CricutDriver` (implementeert `opencut_driver_api::Driver`): controleert
  afmetingen, gereedschap en instellingen tegen het model.
* `ProtocolCodec`-trait: plug-in voor het machineprotocol. Zonder codec geeft
  `encode` een duidelijke melding in plaats van een vage I/O-fout.

## Opnametool (clean-room stap 1)

`cricut-capture` leest een eigen opname van het verkeer tussen Design Space en
je machine (Wireshark/USBPcap of Android-btsnoop) en maakt een overzicht,
JSON Lines en een spec-sjabloon. Hij stuurt niets naar de machine. Zie
`docs/OPNAME.md`.

## Bouwen

Verwacht een checkout van `opencut` naast deze map:

```
git clone https://github.com/firefly2008/opencut
git clone <deze repo> opencut-cricut
cd opencut-cricut && cargo test
```

## Licentie

MIT OR Apache-2.0.
