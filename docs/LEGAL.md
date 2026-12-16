# Juridische grenzen (strenger dan OpenCut)

1. **Nooit** in deze repo: firmware-dumps, sleutels, certificaten, code of
   data uit Cricut Design Space of Cricut-firmware, of afgeleiden daarvan.
2. **Geen codec** voor de fabrieksfirmware vóór schriftelijk advies van een
   IT-jurist. Achtergrond: Cricut (Provo Craft) procedeerde in 2010-2011 tegen
   Make-the-Cut en Sure Cuts A Lot. Het versleutelde protocol valt mogelijk
   onder bescherming van technische voorzieningen (EU-richtlijn 2001/29 art. 6;
   VS: DMCA §1201). Of de interoperabiliteitsuitzondering (richtlijn 2009/24
   art. 6, Auteurswet art. 45m) dit dekt, is precies de vraag voor de jurist
   (zie `JURIST-VRAGEN.md`).
3. Een eventuele codec wordt clean-room gebouwd (`CLEAN-ROOM.md`) en blijft
   een aparte plug-in, zodat deze crate ook zonder codec bruikbaar en
   verspreidbaar blijft.
4. Merknamen alleen beschrijvend ("werkt met Cricut Explore 4").
